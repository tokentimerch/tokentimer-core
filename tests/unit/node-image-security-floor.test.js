"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

test("shipped Core Node images meet the 22.24.0 security floor", () => {
  const root = path.resolve(__dirname, "../..");
  const files = execFileSync("git", ["ls-files", "-z", "--", "apps/*/Dockerfile*", "deploy/compose/Dockerfile*"], { cwd: root, encoding: "utf8" }).split("\0").filter(Boolean);
  const images = [];
  for (const file of files) {
    const source = fs.readFileSync(path.join(root, file), "utf8");
    for (const match of source.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?node:([^\s]+)/gmi)) images.push({ file, tag: match[1] });
  }
  assert.ok(images.length > 0, "No Core Node image stages found");
  const unsafe = images.filter(({ tag }) => {
    const version = /^22\.(\d+)\.(\d+)(?:-|$)/.exec(tag);
    return !version || Number(version[1]) < 24;
  });
  assert.deepEqual(unsafe, [], "Core image stages must pin Node 22.24.0 or newer within Node 22");
});
