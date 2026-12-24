"use strict";

const { spawnSync } = require("child_process");
const { normalizeRepoPath } = require("./paths");

// Git runs without a shell, so revision suffixes such as HEAD~1 are safe here.
// A leading dash is refused because Git would read it as an option.
const REF_PATTERN = /^[A-Za-z0-9._\/@][A-Za-z0-9._\/~^@-]*$/;

function assertSafeRef(ref, label) {
  if (typeof ref !== "string" || !REF_PATTERN.test(ref) || ref.includes("..")) {
    const error = new Error("Invalid " + label + " ref");
    error.code = "INVALID_REF";
    throw error;
  }
}

function runGit(repoRoot, args) {
  const result = spawnSync("git", ["-C", repoRoot, ...args], {
    encoding: "utf8",
    shell: false,
    windowsHide: true,
  });
  return result;
}

function resolveCommit(repoRoot, ref) {
  assertSafeRef(ref, "git");
  const result = runGit(repoRoot, ["rev-parse", "--verify", ref + "^{commit}"]);
  if (result.status !== 0) return null;
  return result.stdout.trim();
}

function readDiff(repoRoot, baseRef, headRef) {
  const base = resolveCommit(repoRoot, baseRef);
  const head = resolveCommit(repoRoot, headRef);
  if (!base || !head) {
    return { ok: false, reason: "base-or-head-unavailable", base, head, changes: [] };
  }
  const mergeBase = runGit(repoRoot, ["merge-base", base, head]);
  const diffBase = mergeBase.status === 0 && mergeBase.stdout.trim() ? mergeBase.stdout.trim() : base;
  const result = runGit(repoRoot, ["diff", "--name-status", "-z", "-M", diffBase, head]);
  if (result.status !== 0) {
    return { ok: false, reason: "diff-unavailable", base, head, changes: [] };
  }
  return { ok: true, base, head, mergeBase: diffBase, changes: parseNameStatus(result.stdout) };
}

function parseNameStatus(stdout) {
  const parts = stdout.split("\0").filter((part, index, all) => !(part === "" && index === all.length - 1));
  const changes = [];
  for (let i = 0; i < parts.length; ) {
    const status = parts[i++];
    if (!status) break;
    if (status.startsWith("R") || status.startsWith("C")) {
      const from = normalizeRepoPath(parts[i++] || "");
      const to = normalizeRepoPath(parts[i++] || "");
      changes.push({ status: status[0], from, path: to });
    } else {
      const filePath = normalizeRepoPath(parts[i++] || "");
      changes.push({ status: status[0], path: filePath });
    }
  }
  return changes;
}

module.exports = {
  assertSafeRef,
  readDiff,
  parseNameStatus,
  resolveCommit,
};
