#!/usr/bin/env node
"use strict";

// Asserts that pnpm-lock.yaml actually resolves the security-patched versions
// pinned in pnpm-workspace.yaml overrides. This catches the failure mode where
// override configuration moves (or is duplicated) and silently stops applying.
// Checks the Core lockfile against its declared dependency overrides.

const fs = require("node:fs");
const path = require("node:path");

const repoRoot = path.resolve(__dirname, "..");
const lockPath = path.join(repoRoot, "pnpm-lock.yaml");
const pkgPath = path.join(repoRoot, "package.json");

// name -> { major: expected version } ; major "*" means any major.
// Keep in sync with the overrides block in pnpm-workspace.yaml.
const REQUIRED_PINS = {
  glob: { 7: "forbidden", 8: "forbidden", 9: "15.0.20", 10: "15.0.20", 11: "15.0.20", 12: "15.0.20", 13: "15.0.20", 14: "15.0.20", 15: "15.0.20" },
  tar: { "*": "7.5.7" },
  "fast-xml-builder": { "*": "1.3.2" },
  "fast-xml-parser": { "*": "5.12.1" },
  minimatch: { "*": "11.0.31" },
  "brace-expansion": { "*": "5.1.6" },
  "path-to-regexp": { "*": "8.4.0" },
  yaml: { "*": "1.10.3" },
  "js-yaml": { "*": "4.3.3" },
  nodemailer: { "*": "10.1.4" },
  sharp: { "*": "0.35.5" },
  "source-map-js": { "*": "1.2.2" },
  vite: { "*": "6.4.6" },
  vitest: { "*": "4.1.12" },
  "@vitest/mocker": { "*": "4.1.12" },
  browserslist: { "*": "4.28.7" },
  "baseline-browser-mapping": { "*": "2.11.0" },
  "@humanfs/node": { "*": "0.16.8" },
  rollup: { "*": "4.60.0" },
  flatted: { "*": "3.4.2" },
  "serialize-javascript": { "*": "7.1.3" },
  picomatch: { 2: "2.3.2", 4: "4.0.4" },
  ajv: { 6: "6.15.0" },
  semver: { 7: "7.8.6" },
  lodash: { "*": "4.18.1" },
  "follow-redirects": { "*": "1.16.2" },
  postcss: { "*": "8.5.26" },
  nanoid: { "*": "3.3.18" },
  "@babel/core": { "*": "7.29.6" },
  qs: { "*": "6.16.1" },
  "ip-address": { "*": "10.7.4" },
  "form-data": { "*": "4.0.6" },
  ws: { "*": "8.23.4" },
  "fast-uri": { "*": "3.1.9" },
  "proxy-addr": { "*": "2.0.8" },
};

function fail(message) {
  console.error(`check-lockfile-overrides: ${message}`);
  process.exit(1);
}

if (!fs.existsSync(lockPath)) {
  fail("pnpm-lock.yaml not found");
}

// Guard against introducing a second override location: pnpm-workspace.yaml
// is canonical.
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
if (pkg.pnpm && pkg.pnpm.overrides) {
  fail(
    "package.json contains pnpm.overrides; the canonical override location is pnpm-workspace.yaml (remove the package.json set to avoid two diverging sources)",
  );
}

const lock = fs.readFileSync(lockPath, "utf8");
const problems = [];
let checked = 0;

for (const [name, pins] of Object.entries(REQUIRED_PINS)) {
  // Match resolved package keys, e.g. "  lodash@4.18.1:" or
  // "  'brace-expansion@2.0.3':" and dependency specs "lodash: 4.18.1".
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const keyPattern = new RegExp(`^\\s+'?${escaped}@(\\d+)((?:\\.\\d+)+[^':\\s(]*)'?:`, "gm");
  const found = new Set();
  let match;
  while ((match = keyPattern.exec(lock)) !== null) {
    found.add(`${match[1]}${match[2]}`);
  }
  for (const version of found) {
    checked++;
    const major = version.split(".")[0];
    const expected = pins[major] ?? pins["*"];
    if (expected === undefined) {
      continue; // major not covered by a pin
    }
    if (expected === "forbidden") {
      problems.push(`${name}@${version} is inside a vulnerable range and must not resolve`);
      continue;
    }
    if (version !== expected) {
      problems.push(`${name}@${version} resolved in lockfile but override requires ${expected}`);
    }
  }
}

if (problems.length > 0) {
  for (const problem of problems) {
    console.error(`check-lockfile-overrides: ${problem}`);
  }
  fail(`${problems.length} security override pin(s) not honored by pnpm-lock.yaml`);
}

const controllerDockerfilePath = path.join(repoRoot, "apps/k8s-controller/Dockerfile");
if (!fs.existsSync(controllerDockerfilePath)) {
  fail("apps/k8s-controller/Dockerfile not found");
}
const jsYamlPin = REQUIRED_PINS["js-yaml"]["*"];
const controllerDockerfile = fs.readFileSync(controllerDockerfilePath, "utf8");
const controllerJsYamlAssert = `test "$js_yaml_store" = "js-yaml@${jsYamlPin}"`;
if (!controllerDockerfile.includes(controllerJsYamlAssert)) {
  fail(
    `apps/k8s-controller/Dockerfile must assert ${controllerJsYamlAssert}; Grype catalogs leftover js-yaml store entries in that image`,
  );
}

console.log(`check-lockfile-overrides: ok (${checked} resolved version(s) checked against required pins)`);
