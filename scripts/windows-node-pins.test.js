"use strict";

// Every copy of the bundled Windows Node.js version and digests must match
// packages/agent/scripts/windows-runtime-package.js. The scan is repository-wide,
// so a new copy fails until it is registered here with the values it carries.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { VERSION, RUNTIMES } = require("../packages/agent/scripts/windows-runtime-package.js");

const ROOT = path.resolve(__dirname, "..");
const PINS = Object.freeze({
  "amd64.zip": RUNTIMES.amd64.zipSha256,
  "amd64.exe": RUNTIMES.amd64.sha256,
  "arm64.zip": RUNTIMES.arm64.zipSha256,
  "arm64.exe": RUNTIMES.arm64.sha256,
});
// Historical release records, changelogs and lock files are not live copies.
const EXCLUDED = [
  /^CHANGELOG\.md$/,
  /^docs\//,
  /^\.github\/maintainers\//,
  /^\.github\/releases\//,
  /^pnpm-lock\.yaml$/,
  /^scripts\/windows-node-pins\.test\.js$/,
];
// version: true means the file must contain VERSION; fixtureVersion names a
// deliberately different Node version used by a test fixture, with the reason.
const COPIES = new Map([
  [".github/workflows/windows-agent-bundled-signing.yml", { pins: ["amd64.exe"], version: true }],
  [".github/workflows/windows-agent-signing-pilot.yml", { pins: ["amd64.zip", "amd64.exe", "arm64.zip"] }],
  [".github/workflows/windows-agent-signing-preflight.yml", { pins: Object.keys(PINS), version: true }],
  ["infra/certops-adcs/install-store-acme-member-recipient.ps1", { pins: ["amd64.exe"], version: true }],
  ["infra/certops-adcs/probe-store-acme-member-retention.ps1", { pins: ["amd64.exe"], version: true }],
  ["infra/certops-adcs/signed-iis/Protect-SignedIisAcceptanceRuntime.ps1", { pins: [], version: true }],
  ["infra/certops-adcs/signed-iis/Receive-SignedIisPrivateMedia.ps1", { pins: ["amd64.exe"], version: true }],
  ["infra/certops-adcs/signed-iis/SignedIisCaObservationServer.psm1", { pins: ["amd64.exe"] }],
  ["infra/certops-adcs/stage-store-acme-member-runtime.ps1", { pins: ["amd64.zip", "amd64.exe"], version: true }],
  ["infra/certops-adcs/stage-store-calibration-member.ps1", { pins: ["amd64.zip", "amd64.exe"], version: true }],
  ["infra/certops-adcs/store-acme-pebble-startup.cjs", { pins: ["amd64.exe"], version: true }],
  ["infra/certops-adcs/store-acme-receiver-runtime.ps1", { pins: ["amd64.zip", "amd64.exe"], version: true }],
  ["infra/certops-adcs/store-acme-staged-pebble.cjs", { pins: [], version: true }],
  ["infra/certops-adcs/store-calibration-ca-winrm.ps1", { pins: ["amd64.exe"] }],
  ["infra/certops-adcs/windows-tools.ps1", { pins: ["amd64.zip", "amd64.exe"] }],
  ["packages/agent/reference/verified-extraction/cmd/runtime-observer/archive.go", { pins: ["amd64.exe", "arm64.exe"] }],
  ["packages/agent/scripts/install-agent.ps1", { pins: ["amd64.exe", "arm64.exe"] }],
  ["packages/agent/scripts/windows-runtime-package.js", { pins: Object.keys(PINS), version: true }],
  ["packages/agent/scripts/windows-upgrade-recovery.test.js", { pins: ["amd64.exe"], version: true }],
  ["scripts/agent-sbom-enrich.py", { pins: Object.keys(PINS), version: true }],
  ["scripts/agent-sbom-generate.test.py", { version: true }],
  ["scripts/certops-acme-store-receiver-runtime.test.ps1", { pins: ["amd64.zip", "amd64.exe"], version: true }],
  ["scripts/agent-sbom-enrich.test.py", { fixtureVersion: "1.2.3", reason: "enrichment fixture with a synthetic Node version name" }],
  ["scripts/certops-adcs-domain-member.test.js", { fixtureVersion: "24.9.0", reason: "domain-member fixture uses an older Node archive name" }],
]);

const PINNED_LINE = /win|node\.exe|\.zip/i;
const WINDOWS_VERSION_TOKEN = /node-v(\d+\.\d+\.\d+)-win-/g;

function trackedFiles() {
  return execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { cwd: ROOT, encoding: "utf8" })
    .split("\n").filter(Boolean).filter(file => !EXCLUDED.some(pattern => pattern.test(file)));
}

function scan(file) {
  let text;
  try { text = fs.readFileSync(path.join(ROOT, file), "utf8"); } catch { return null; }
  if (text.includes("\0")) return null;
  const pins = new Set();
  const versions = new Set();
  let windowsVersion = false;
  for (const line of text.split(/\r?\n/)) {
    const windows = PINNED_LINE.test(line);
    for (const [name, value] of Object.entries(PINS)) if (line.includes(value)) pins.add(name);
    for (const match of line.matchAll(WINDOWS_VERSION_TOKEN)) versions.add(match[1]);
    if (windows && line.includes(VERSION)) windowsVersion = true;
  }
  return { text, pins, versions, windowsVersion };
}

test("every copy of the Windows Node.js pin is registered and matches the packager", () => {
  const unregistered = [];
  const stale = [];
  const seen = new Set();
  for (const file of trackedFiles()) {
    const found = scan(file);
    if (!found) continue;
    const hit = found.pins.size > 0 || found.windowsVersion || found.versions.size > 0;
    if (!hit) continue;
    seen.add(file);
    const copy = COPIES.get(file);
    if (!copy) { unregistered.push(file); continue; }
    if (copy.fixtureVersion) {
      assert.ok(copy.reason, `${file} needs a reason`);
      if (![...found.versions].every(version => version === copy.fixtureVersion)) stale.push(`${file} has an unregistered Windows Node version`);
      continue;
    }
    if (copy.version === true && !found.text.includes(VERSION)) stale.push(`${file} no longer contains ${VERSION}`);
    for (const name of copy.pins || []) if (!found.pins.has(name)) stale.push(`${file} no longer contains ${name}`);
    if (copy.pins && copy.pins.length === 0 && found.pins.size) stale.push(`${file} now contains a pinned digest`);
    for (const version of found.versions) if (version !== VERSION && !copy.fixtureVersion) stale.push(`${file} pins node-v${version} for Windows`);
  }
  for (const file of COPIES.keys()) if (!seen.has(file)) stale.push(`${file} is registered but no longer carries a pin`);
  assert.deepEqual(unregistered, [], `new Windows Node pin copies must be registered in windows-node-pins.test.js: ${unregistered.join(", ")}`);
  assert.deepEqual(stale, [], "registered Windows Node pin copies differ from windows-runtime-package.js");
});

test("the registry only lists values that the packager defines", () => {
  for (const copy of COPIES.values()) {
    for (const name of copy.pins || []) assert.ok(Object.hasOwn(PINS, name), `unknown pin name ${name}`);
  }
});
