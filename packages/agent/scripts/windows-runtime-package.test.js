"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { VERSION, RUNTIMES, markBundledPackage, markBundledInstaller, compileWindowsStoreQualification, buildWindowsArchives } = require("./windows-runtime-package");
const { parseArgs } = require("./pack-release");

test("marks only a Windows artifact as bundled and refuses an ambiguous source flavor", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-node-flavor-test-"));
  try {
    const filename = path.join(dir, "package.json");
    fs.writeFileSync(filename, JSON.stringify({ name: "agent", version: "1.2.3" }));
    markBundledPackage(dir);
    assert.deepEqual(JSON.parse(fs.readFileSync(filename, "utf8")), { name: "agent", version: "1.2.3", windowsBundledRuntime: true });
    assert.throws(() => markBundledPackage(dir), /already declares/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("sets the bundled flag in the packaged installer and rejects missing or ambiguous flags", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-node-installer-flavor-"));
  try {
    fs.mkdirSync(path.join(dir, "scripts"));
    const filename = path.join(dir, "scripts", "install-agent.ps1");
    const legacy = "$script:RequiresBundledRuntime = $false\r\nWrite-Host ok\r\n";
    fs.writeFileSync(filename, legacy);
    markBundledInstaller(dir);
    assert.equal(fs.readFileSync(filename, "utf8"), legacy.replace("$false", "$true"));
    assert.throws(() => markBundledInstaller(dir), /exactly one false/);
    fs.writeFileSync(filename, "Write-Host ok\n");
    assert.throws(() => markBundledInstaller(dir), /exactly one false/);
    fs.writeFileSync(filename, legacy + legacy);
    assert.throws(() => markBundledInstaller(dir), /exactly one false/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

const qualificationCases = [
  ["adcs-iis", ["windows-store-only-adcs-v1", "windows-store-iis-consumers-v1"]],
  ["adcs-proof-only", ["windows-store-only-adcs-v1", "adcs-store-proof-only-v1"]],
  ["acme-store", ["windows-store-only-acme-v1"]],
];

for (const [profile, capabilities] of qualificationCases) {
  test(`compiles only the capabilities selected by the ${profile} qualification profile`, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-store-qualification-"));
    try {
      const capabilityPath = path.join(dir, "src", "capabilities");
      fs.mkdirSync(capabilityPath, { recursive: true });
      const input = path.join(capabilityPath, "qualified-capabilities.json");
      const shipped = require("../src/capabilities/qualified-capabilities.json");
      for (const [, storeCapabilities] of qualificationCases) {
        assert.ok(storeCapabilities.every(capability => !shipped.qualified.includes(capability)));
      }
      fs.writeFileSync(input, JSON.stringify(shipped));
      const expected = [...shipped.qualified, ...capabilities];
      compileWindowsStoreQualification(dir, profile);
      assert.deepEqual(JSON.parse(fs.readFileSync(input, "utf8")), { ...shipped, qualified: expected });
      assert.deepEqual(require(path.join(capabilityPath, "qualified-capabilities.generated.js")).qualified, expected);
      assert.throws(() => compileWindowsStoreQualification(dir, "acme-store"), /absent from the generic archive/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test("the packer defaults to the standard manifest and requires explicit Windows qualification", () => {
  const runtime = ["--windows-runtime-dir", "runtime"];
  assert.equal(parseArgs(runtime).windowsStoreQualification, undefined);
  assert.equal(parseArgs([...runtime, "--windows-store-iis-qualification"]).windowsStoreQualification, "adcs-iis");
  for (const [profile] of qualificationCases) {
    assert.equal(parseArgs([...runtime, "--windows-store-qualification", profile]).windowsStoreQualification, profile);
  }
  assert.throws(() => parseArgs(["--windows-store-qualification", "acme-store"]), /requires --windows-runtime-dir/);
  assert.throws(() => parseArgs([...runtime, "--windows-store-qualification"]), /requires adcs-iis/);
  assert.throws(() => parseArgs([...runtime, "--windows-store-qualification", "toString"]), /requires adcs-iis/);
  assert.throws(() => parseArgs([...runtime, "--windows-store-iis-qualification", "--windows-store-qualification",
    "acme-store"]), /Select one/);
});

test("rejects a changed upstream runtime before extraction or creating an archive", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-node-package-test-"));
  try {
    const out = path.join(dir, "out");
    fs.mkdirSync(out);
    fs.writeFileSync(path.join(dir, `node-v${VERSION}-win-${RUNTIMES.amd64.upstream}.zip`), "changed archive");
    assert.throws(() => buildWindowsArchives("unused.tgz", dir, out, "0.0.0"), /Node archive checksum mismatch/);
    assert.deepEqual(fs.readdirSync(out), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
