"use strict";

function normalizeRepoPath(input) {
  if (typeof input !== "string") return "";
  let value = input.replace(/\\/g, "/").trim();
  if (value.startsWith("./")) value = value.slice(2);
  while (value.startsWith("/")) value = value.slice(1);
  return value;
}

function matchesPrefix(filePath, prefix) {
  const normalized = normalizeRepoPath(filePath);
  const rule = normalizeRepoPath(prefix);
  if (!rule) return false;
  if (rule.endsWith("/")) return normalized === rule.slice(0, -1) || normalized.startsWith(rule);
  return normalized === rule || normalized.startsWith(rule + "/");
}

function longestPrefixMatch(filePath, rules) {
  let best = null;
  for (const rule of rules) {
    if (!matchesPrefix(filePath, rule.prefix)) continue;
    if (!best || normalizeRepoPath(rule.prefix).length > normalizeRepoPath(best.prefix).length) {
      best = rule;
    }
  }
  return best;
}

module.exports = {
  normalizeRepoPath,
  matchesPrefix,
  longestPrefixMatch,
};
