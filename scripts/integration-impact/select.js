"use strict";

const { matchesPrefix, longestPrefixMatch, normalizeRepoPath } = require("./paths");
const { indexTests } = require("./model");
const { readSuite } = require("./suite");

function selectIntegrationTests(options) {
  const repoRoot = options.repoRoot;
  const suiteName = options.suite || "core";
  const forceFull = Boolean(options.forceFull);
  const release = Boolean(options.release);
  const suite = readSuite(repoRoot, suiteName);
  const suiteSet = new Set(suite.files);

  const baseResult = {
    schemaVersion: 1,
    suite: suiteName,
    base: options.base || null,
    head: options.head || null,
    forceFull,
    release,
    suiteSize: suite.files.length,
  };

  if (forceFull || release) {
    return fullResult(baseResult, suite.files, forceFull ? "force-full" : "release-full");
  }
  if (!options.modelResult || !options.modelResult.ok) {
    return fullResult(baseResult, suite.files, options.modelResult ? options.modelResult.reason : "model-invalid");
  }
  if (!options.diff || !options.diff.ok) {
    return fullResult(baseResult, suite.files, options.diff ? options.diff.reason : "diff-unavailable");
  }

  const model = options.modelResult.model;
  const testToGroup = indexTests(model);
  const unclassifiedSuite = suite.files.filter((file) => !testToGroup.has(file));
  if (unclassifiedSuite.length > 0) {
    return fullResult(baseResult, suite.files, "unclassified-suite-test", unclassifiedSuite);
  }

  const selectedGroups = new Set();
  const directTests = new Set();
  const reasons = [];

  for (const change of options.diff.changes) {
    const paths = [change.path, change.from].filter(Boolean).map(normalizeRepoPath);
    for (const filePath of paths) {
      if (change.status === "D" || change.status === "R") {
        if (suiteSet.has(filePath) || filePath.startsWith("tests/integration/")) {
          return fullResult(baseResult, suite.files, "test-removed-or-renamed", [filePath]);
        }
      }
      if (suiteSet.has(filePath)) {
        directTests.add(filePath);
        selectedGroups.add(testToGroup.get(filePath));
        reasons.push({ path: filePath, reason: "direct-test-change", group: testToGroup.get(filePath) });
        continue;
      }
      if (filePath.startsWith("tests/integration/") && filePath.endsWith(".js")) {
        return fullResult(baseResult, suite.files, "integration-helper-change", [filePath]);
      }
      if (model.fullPaths.some((prefix) => matchesPrefix(filePath, prefix))) {
        return fullResult(baseResult, suite.files, "cross-cutting-path", [filePath]);
      }
      if (model.noImpactPaths.some((prefix) => matchesPrefix(filePath, prefix))) {
        reasons.push({ path: filePath, reason: "no-integration-impact" });
        continue;
      }
      const source = longestPrefixMatch(filePath, model.sources);
      if (!source) {
        return fullResult(baseResult, suite.files, "unclassified-path", [filePath]);
      }
      for (const groupId of source.groups) selectedGroups.add(groupId);
      reasons.push({ path: filePath, reason: "source-map", groups: source.groups.slice() });
    }
  }

  expandImpactedGroups(model.groups, selectedGroups);
  const selectedTests = suite.files.filter((file) => directTests.has(file) || selectedGroups.has(testToGroup.get(file)));
  return {
    ...baseResult,
    full: false,
    fallbackReason: null,
    domains: [...selectedGroups].sort(),
    selectedTests,
    selectedSize: selectedTests.length,
    reasons,
  };
}

function expandImpactedGroups(groups, selected) {
  // Dependents first: a changed group can break tests that rely on it.
  // Dependencies are added afterward, and those dependency-only groups do
  // not pull in their own dependents. Otherwise selecting any group that
  // depends on auth would also select every other group that depends on auth.
  expandWhile(groups, selected, (id, otherId, group) => group.dependsOn.includes(id));
  expandWhile(groups, selected, (id, otherId, group) => groups[id].dependsOn.includes(otherId));
}

function expandWhile(groups, selected, shouldAdd) {
  let changed = true;
  while (changed) {
    changed = false;
    for (const id of [...selected]) {
      for (const otherId of Object.keys(groups)) {
        if (!selected.has(otherId) && shouldAdd(id, otherId, groups[otherId])) {
          selected.add(otherId);
          changed = true;
        }
      }
    }
  }
}

function fullResult(base, suiteFiles, reason, paths) {
  return {
    ...base,
    full: true,
    fallbackReason: reason,
    fallbackPaths: paths || [],
    domains: ["*"],
    selectedTests: suiteFiles.slice(),
    selectedSize: suiteFiles.length,
    reasons: [],
  };
}

module.exports = { selectIntegrationTests };
