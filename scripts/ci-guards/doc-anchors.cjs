"use strict";

const path = require("node:path");

async function main() {
  const { checkMarkdown, markdownFiles } = await import("../lib/doc-anchors.mjs");
  const root = path.resolve(__dirname, "../..");
  checkMarkdown(root, [
    "README.md", "QUICKSTART.md", "DEVELOPMENT.md", "ROADMAP.md",
    "deploy/helm/README.md", "apps/worker/queue-architecture.md",
    ".github/maintainers/certops/agent/protocol.md",
    ".github/maintainers/certops/e2e-qualification.md",
    ...markdownFiles(root, "docs"),
  ], path.join(__dirname, "doc-anchors.txt"), { update: process.argv.includes("--update") });
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
