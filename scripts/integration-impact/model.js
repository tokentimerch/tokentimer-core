"use strict";

const fs = require("fs");
const path = require("path");
const { normalizeRepoPath } = require("./paths");

const DEFAULT_MODEL = "tests/integration/impact-model.json";

function loadModel(repoRoot, modelPath) {
  const absolute = path.resolve(repoRoot, modelPath || DEFAULT_MODEL);
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(absolute, "utf8"));
  } catch (error) {
    return { ok: false, reason: "model-unreadable", detail: error.message };
  }
  const checked = validateModel(parsed);
  if (!checked.ok) return checked;
  return { ok: true, model: parsed, path: normalizeRepoPath(path.relative(repoRoot, absolute)) };
}

function validateModel(model) {
  if (!model || typeof model !== "object" || Array.isArray(model)) {
    return { ok: false, reason: "model-invalid", detail: "model must be an object" };
  }
  if (model.schemaVersion !== 1) {
    return { ok: false, reason: "model-invalid", detail: "unsupported schemaVersion" };
  }
  if (!model.groups || typeof model.groups !== "object" || Array.isArray(model.groups)) {
    return { ok: false, reason: "model-invalid", detail: "groups must be an object" };
  }
  const groupIds = Object.keys(model.groups);
  if (groupIds.length === 0) {
    return { ok: false, reason: "model-invalid", detail: "groups must not be empty" };
  }
  const seenTests = new Map();
  for (const id of groupIds) {
    const group = model.groups[id];
    if (!group || !Array.isArray(group.tests) || !Array.isArray(group.dependsOn)) {
      return { ok: false, reason: "model-invalid", detail: "group " + id + " needs tests and dependsOn" };
    }
    for (const dep of group.dependsOn) {
      if (!model.groups[dep]) {
        return { ok: false, reason: "model-invalid", detail: "group " + id + " depends on unknown group " + dep };
      }
    }
    for (const testFile of group.tests) {
      const normalized = normalizeRepoPath(testFile);
      if (!normalized.startsWith("tests/integration/") || !normalized.endsWith(".js")) {
        return { ok: false, reason: "model-invalid", detail: "invalid test path " + testFile };
      }
      if (seenTests.has(normalized)) {
        return { ok: false, reason: "model-invalid", detail: "test listed twice: " + normalized };
      }
      seenTests.set(normalized, id);
    }
  }
  const cycle = findCycle(model.groups);
  if (cycle) {
    return { ok: false, reason: "model-cycle", detail: cycle.join(" -> ") };
  }
  if (!Array.isArray(model.sources) || !Array.isArray(model.fullPaths) || !Array.isArray(model.noImpactPaths)) {
    return { ok: false, reason: "model-invalid", detail: "sources, fullPaths and noImpactPaths must be arrays" };
  }
  for (const source of model.sources) {
    if (!source || typeof source.prefix !== "string" || !Array.isArray(source.groups) || source.groups.length === 0) {
      return { ok: false, reason: "model-invalid", detail: "each source needs a prefix and groups" };
    }
    for (const groupId of source.groups) {
      if (!model.groups[groupId]) {
        return { ok: false, reason: "model-invalid", detail: "source " + source.prefix + " names unknown group " + groupId };
      }
    }
  }
  return { ok: true, testToGroup: seenTests };
}

function findCycle(groups) {
  const visiting = new Set();
  const visited = new Set();
  const stack = [];
  function walk(id) {
    if (visiting.has(id)) {
      const start = stack.indexOf(id);
      return stack.slice(start).concat(id);
    }
    if (visited.has(id)) return null;
    visiting.add(id);
    stack.push(id);
    for (const dep of groups[id].dependsOn) {
      const cycle = walk(dep);
      if (cycle) return cycle;
    }
    stack.pop();
    visiting.delete(id);
    visited.add(id);
    return null;
  }
  for (const id of Object.keys(groups)) {
    const cycle = walk(id);
    if (cycle) return cycle;
  }
  return null;
}

function indexTests(model) {
  const testToGroup = new Map();
  for (const [id, group] of Object.entries(model.groups)) {
    for (const testFile of group.tests) testToGroup.set(normalizeRepoPath(testFile), id);
  }
  return testToGroup;
}

module.exports = {
  DEFAULT_MODEL,
  loadModel,
  validateModel,
  indexTests,
};
