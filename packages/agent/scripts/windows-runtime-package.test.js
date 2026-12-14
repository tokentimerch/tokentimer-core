"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { zip } = require("../../../scripts/test-support/final-package-evidence.cjs");
const { renderGeneratedModule } = require("./build-qualified-capabilities");
const { VERSION, RUNTIMES, digest, markBundledPackage, markBundledInstaller, compileWindowsStoreQualification, buildWindowsArchives } = require("./windows-runtime-package");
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
  ["store-release-candidate", ["windows-store-only-adcs-v1", "adcs-store-proof-only-v1",
    "windows-store-only-acme-v1", "windows-store-iis-consumers-v1"]],
];

for (const [profile, capabilities] of qualificationCases) {
  test(`compiles only the capabilities selected by the ${profile} qualification profile`, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-store-qualification-"));
    try {
      const capabilityPath = path.join(dir, "src", "capabilities");
      fs.mkdirSync(capabilityPath, { recursive: true });
      const input = path.join(capabilityPath, "qualified-capabilities.json");
      const shipped = require("../src/capabilities/qualified-capabilities.json");
      const storeCapabilities = new Set(qualificationCases.flatMap(([, names]) => names));
      const shippedBase = shipped.qualified.filter(capability => !storeCapabilities.has(capability));
      for (const [, names] of qualificationCases) {
        assert.ok(names.every(capability => shipped.qualified.includes(capability)));
      }
      fs.writeFileSync(input, JSON.stringify(shipped));
      const expected = [...shippedBase, ...capabilities];
      compileWindowsStoreQualification(dir, profile);
      assert.deepEqual(JSON.parse(fs.readFileSync(input, "utf8")), { ...shipped, qualified: expected });
      const generated = path.join(capabilityPath, "qualified-capabilities.generated.js");
      assert.deepEqual(require(generated).qualified, expected);
      compileWindowsStoreQualification(dir, "acme-store");
      const acmeExpected = [...shippedBase, "windows-store-only-acme-v1"];
      delete require.cache[require.resolve(generated)];
      assert.deepEqual(JSON.parse(fs.readFileSync(input, "utf8")).qualified, acmeExpected);
      assert.deepEqual(require(generated).qualified, acmeExpected);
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

test("an explicit Store profile changes only the capability manifests in the AMD64 bundle", t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-store-windows-bundles-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const tar = (...args) => execFileSync("tar", args, { timeout: 10000 });
  const packageRoot = path.join(dir, "package");
  const capabilities = require("../src/capabilities/qualified-capabilities.json");
  const manifest = "package/src/capabilities/qualified-capabilities.json";
  const generated = "package/src/capabilities/qualified-capabilities.generated.js";
  const files = new Map([
    ["package/package.json", JSON.stringify({ name: "@tokentimer/agent", version: "0.0.0" })],
    ["package/scripts/install-agent.ps1", "$script:RequiresBundledRuntime = $false\n"],
    ["package/src/fixture.js", "unsigned fixture\n"],
    [manifest, JSON.stringify(capabilities)],
    [generated, renderGeneratedModule(capabilities.qualified)],
  ]);
  for (const [entry, bytes] of files) {
    const target = path.join(dir, entry);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
  }
  const generic = path.join(dir, "agent.tgz");
  tar("-czf", generic, "-C", path.dirname(packageRoot), "package");
  const genericBytes = fs.readFileSync(generic);

  // The regular archive and executable digest checks still run. These local
  // fixtures do not contain or execute the production Node.js binaries.
  for (const pin of Object.values(RUNTIMES)) {
    const original = { ...pin };
    t.after(() => Object.assign(pin, original));
    const prefix = `node-v${VERSION}-win-${pin.upstream}`;
    const executable = Buffer.from(`non-executable ${pin.upstream} fixture`);
    const runtimeZip = zip([[prefix + "/node.exe", executable], [prefix + "/LICENSE", "fixture license"]]);
    fs.writeFileSync(path.join(dir, prefix + ".zip"), runtimeZip);
    pin.zipSha256 = digest(runtimeZip);
    pin.sha256 = digest(executable);
  }

  function bundle(profile) {
    const out = fs.mkdtempSync(path.join(dir, "out-"));
    const inputs = ["--windows-runtime-dir", dir];
    if (profile) inputs.push("--windows-store-qualification", profile);
    const { windowsStoreQualification } = parseArgs(inputs);
    const outputs = buildWindowsArchives(generic, dir, out, "0.0.0", { windowsStoreQualification });
    return Object.fromEntries(outputs.map(({ archive, architecture, sha256 }) => {
      const entries = tar("-tzf", archive).toString().trim().split(/\r?\n/);
      const contents = new Map(entries.filter(entry => !entry.endsWith("/"))
        .map(entry => [entry, tar("-xOf", archive, entry)]));
      assert.equal(digest(fs.readFileSync(archive)), sha256);
      assert.equal(fs.readFileSync(archive + ".sha256", "utf8"), `${sha256}  ${path.basename(archive)}\n`);
      return [architecture, { archive: path.basename(archive), contents }];
    }));
  }

  const standard = bundle();
  const before = standard.amd64.contents;
  assert.deepEqual(JSON.parse(before.get(manifest)), capabilities);
  for (const [profile, selected] of qualificationCases) {
    const actual = bundle(profile);
    const after = actual.amd64.contents;
    const suffix = profile === "adcs-iis" ? "" : `-qualification-${profile}`;
    assert.equal(actual.amd64.archive, `tokentimer-agent-0.0.0-windows-amd64${suffix}.tgz`);
    assert.deepEqual(actual.arm64, standard.arm64);
    assert.deepEqual(new Set(after.keys()), new Set(before.keys()));
    const changed = [...after.keys()].filter(name => !after.get(name).equals(before.get(name)));
    const storeCapabilities = new Set(qualificationCases.flatMap(([, names]) => names));
    const expected = [...capabilities.qualified.filter(capability => !storeCapabilities.has(capability)), ...selected];
    const expectedChanged = new Set([manifest]);
    if (!after.get(generated).equals(before.get(generated))) expectedChanged.add(generated);
    assert.deepEqual(new Set(changed), expectedChanged);
    assert.deepEqual(JSON.parse(after.get(manifest)), { ...capabilities, qualified: expected });
    assert.equal(after.get(generated).toString(), renderGeneratedModule(expected));
    assert.deepEqual(fs.readFileSync(generic), genericBytes);
  }

  const refused = fs.mkdtempSync(path.join(dir, "refused-"));
  assert.throws(() => buildWindowsArchives(generic, dir, refused, "0.0.0",
    { windowsStoreQualification: "unknown" }), /Unknown Windows Store qualification profile/);
  assert.deepEqual(fs.readdirSync(refused), []);
});
