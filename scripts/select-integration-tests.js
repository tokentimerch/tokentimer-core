#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { loadModel } = require("./integration-impact/model");
const { readDiff } = require("./integration-impact/git-diff");
const { selectIntegrationTests } = require("./integration-impact/select");

function parseArgs(argv) {
  const options = {
    repoRoot: process.cwd(),
    suite: "core",
    forceFull: process.env.TT_INTEGRATION_FORCE_FULL === "1",
    release: process.env.TT_INTEGRATION_RELEASE === "1" || isReleaseRef(process.env.GITHUB_REF),
    jsonPath: null,
    summary: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--repo") options.repoRoot = path.resolve(argv[++i]);
    else if (arg === "--base") options.base = argv[++i];
    else if (arg === "--head") options.head = argv[++i];
    else if (arg === "--suite") options.suite = argv[++i];
    else if (arg === "--model") options.model = argv[++i];
    else if (arg === "--json") options.jsonPath = argv[++i];
    else if (arg === "--force-full") options.forceFull = true;
    else if (arg === "--release") options.release = true;
    else if (arg === "--summary") options.summary = true;
    else if (arg === "--help") options.help = true;
    else {
      const error = new Error("Unknown argument: " + arg);
      error.code = "USAGE";
      throw error;
    }
  }
  return options;
}

function isReleaseRef(ref) {
  return typeof ref === "string" && ref.startsWith("refs/tags/");
}

function githubOutput(selection) {
  if (!process.env.GITHUB_OUTPUT) return;
  const lines = [
    "full=" + (selection.full ? "true" : "false"),
    "fallback_reason=" + (selection.fallbackReason || ""),
    "selected_size=" + String(selection.selectedSize),
    "suite_size=" + String(selection.suiteSize),
  ];
  fs.appendFileSync(process.env.GITHUB_OUTPUT, lines.join("\n") + "\n");
}

function writeSummary(selection) {
  if (!process.env.GITHUB_STEP_SUMMARY) return;
  const lines = [
    "## Proposed integration selection",
    "",
    "Shadow mode only. The full integration suite still runs.",
    "",
    "- Suite: `" + selection.suite + "`",
    "- Full fallback: `" + (selection.full ? "yes" : "no") + "`",
    "- Fallback reason: `" + (selection.fallbackReason || "none") + "`",
    "- Selected tests: " + selection.selectedSize + " of " + selection.suiteSize,
    "- Domains: " + selection.domains.join(", "),
    "",
    "Selected tests:",
    "",
  ];
  for (const file of selection.selectedTests) lines.push("- `" + file + "`");
  lines.push("");
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n"));
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help || !options.head) {
    process.stderr.write(
      "Usage: node scripts/select-integration-tests.js --base <ref> --head <ref> [--suite core] [--json path] [--force-full] [--release] [--summary]\n",
    );
    process.exit(options.help ? 0 : 2);
  }
  const modelResult = loadModel(options.repoRoot, options.model);
  const diff =
    options.forceFull || options.release
      ? { ok: true, changes: [] }
      : options.base
        ? readDiff(options.repoRoot, options.base, options.head)
        : { ok: false, reason: "base-or-head-unavailable", changes: [] };
  const selection = selectIntegrationTests({
    repoRoot: options.repoRoot,
    suite: options.suite,
    base: options.base,
    head: options.head,
    forceFull: options.forceFull,
    release: options.release,
    modelResult,
    diff,
  });
  const text = JSON.stringify(selection, null, 2) + "\n";
  if (options.jsonPath) {
    fs.mkdirSync(path.dirname(path.resolve(options.repoRoot, options.jsonPath)), { recursive: true });
    fs.writeFileSync(path.resolve(options.repoRoot, options.jsonPath), text);
  }
  process.stdout.write(text);
  githubOutput(selection);
  if (options.summary) writeSummary(selection);
}

try {
  main();
} catch (error) {
  process.stderr.write((error && error.message ? error.message : String(error)) + "\n");
  process.exit(error && error.code === "USAGE" ? 2 : 1);
}
