"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { parseArgs, runtimeArchitecture, qualificationCapabilitiesSha256, assertBinaryEntries, assertPackageFlavor,
  assertInstallerFlavor, assertPeArchitecture, parseBuildInfo, expectsRevocationHelpers, EXPECTED_BINARIES,
  REVOCATION_BINARIES, MODULE_PATHS } = require("./verify-agent-native-package");
const { renderGeneratedModule } = require("../packages/agent/scripts/build-qualified-capabilities");
const HOST_MODULE = MODULE_PATHS["tokentimer-agent-host"];

const buildInfo = (version = "1.26.10", arch = "amd64", goos = "windows") =>
  `/tmp/agent.exe: go${version}\n\tpath\tgithub.com/tokentimerch/tokentimer-core/packages/agent/windows-service-host\n\tbuild\tCGO_ENABLED=0\n\tbuild\tGOOS=${goos}\n\tbuild\tGOARCH=${arch}\n`;

test("native gate requires exact patch and source provenance", () => {
  const args = ["--archive", "agent.tgz", "--go-version", "1.26.10", "--source-sha", "a".repeat(40), "--out", "receipt.json"];
  assert.equal(parseArgs(args)["go-version"], "1.26.10");
  for (const version of ["1.26", "1.26.x", "latest", "1.27rc1"]) {
    const invalid = [...args]; invalid[3] = version;
    assert.throws(() => parseArgs(invalid), /exact stable Go patch/);
  }
  assert.throws(() => parseArgs(args.filter((_, index) => index !== 4 && index !== 5)), /source-sha/);
  assert.equal(parseArgs([...args, "--qualification-profile", "acme-store"])["qualification-profile"], "acme-store");
  assert.throws(() => parseArgs([...args, "--qualification-profile", "adcs-iis"]), /explicit Store qualification/);
});

test("only an exact reviewed qualification profile admits its amd64 archive name and source version", () => {
  const version = "0.21.0-rc.2";
  const normal = `tokentimer-agent-${version}-windows-amd64.tgz`;
  assert.equal(runtimeArchitecture(normal, version), "amd64");
  assert.equal(runtimeArchitecture(normal.replace("amd64", "arm64"), version), "arm64");
  for (const profile of ["adcs-proof-only", "acme-store"]) {
    const archive = normal.replace(".tgz", `-qualification-${profile}.tgz`);
    assert.equal(runtimeArchitecture(archive, version, profile), "amd64");
    assert.throws(() => runtimeArchitecture(archive, version), /explicit reviewed profile/);
    assert.throws(() => runtimeArchitecture(archive, "0.21.0", profile), /source version/);
    assert.throws(() => runtimeArchitecture(archive.replace("amd64", "arm64"), version, profile), /amd64/);
    assert.throws(() => runtimeArchitecture(normal, version, profile), /reviewed profile/);
    assert.throws(() => runtimeArchitecture(archive, version, "adcs-iis"), /explicit Store qualification/);
    assert.throws(() => runtimeArchitecture(archive, version, profile === "acme-store" ? "adcs-proof-only" : "acme-store"),
      /reviewed profile/);
  }
});

test("the profile proof binds both the exact capability manifest and the generated JavaScript", () => {
  const baseline = ["iis-binding-v1"];
  const cases = {
    "adcs-proof-only": ["windows-store-only-adcs-v1", "adcs-store-proof-only-v1"],
    "acme-store": ["windows-store-only-acme-v1"],
  };
  const sha = input => createHash("sha256").update(input).digest("hex");
  for (const [profile, added] of Object.entries(cases)) {
    const qualified = [...baseline, ...added];
    const manifest = Buffer.from(JSON.stringify({ qualified }));
    const generated = Buffer.from(renderGeneratedModule(qualified));
    assert.equal(qualificationCapabilitiesSha256(profile, baseline, manifest, generated),
      sha(`${sha(manifest)}\n${sha(generated)}\n`));
    assert.equal(qualificationCapabilitiesSha256(profile, qualified, manifest, generated),
      sha(`${sha(manifest)}\n${sha(generated)}\n`));
    assert.throws(() => qualificationCapabilitiesSha256(profile, baseline, manifest, Buffer.from("module.exports = {};")),
      /Generated capabilities differ/);
    assert.throws(() => qualificationCapabilitiesSha256(profile, baseline, Buffer.from('{"qualified":[]}'), generated),
      /Capability manifest differs/);
    assert.throws(() => qualificationCapabilitiesSha256(profile === "acme-store" ? "adcs-proof-only" : "acme-store",
      baseline, manifest, generated), /Capability manifest differs/);
  }
});

test("archive gate refuses missing, duplicated or unexpected executable entries", () => {
  assertBinaryEntries(["package/package.json", ...EXPECTED_BINARIES]);
  assert.throws(() => assertBinaryEntries(EXPECTED_BINARIES.slice(1)), /six expected/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, EXPECTED_BINARIES[0]]), /six expected/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, "package/bin/unknown.exe"]), /six expected/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, "package/../outside"]), /Unsafe archive/);
});

test("Windows archives require exactly the matching bundled runtime executable", () => {
  const amd = "package/runtime/amd64/node.exe";
  const arm = "package/runtime/arm64/node.exe";
  assertBinaryEntries([...EXPECTED_BINARIES, amd], "amd64");
  assertBinaryEntries([...EXPECTED_BINARIES, arm], "arm64");
  assert.throws(() => assertBinaryEntries(EXPECTED_BINARIES, "amd64"), /approved runtime/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, arm], "amd64"), /approved runtime/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, amd, arm], "amd64"), /approved runtime/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, amd, amd], "amd64"), /approved runtime/);
  assert.throws(() => assertBinaryEntries([...EXPECTED_BINARIES, amd], "unknown"), /Unsupported/);
});

test("Windows and generic artifacts declare distinct runtime flavors", () => {
  assertPackageFlavor({ name: "agent" });
  assertPackageFlavor({ name: "agent", windowsBundledRuntime: true }, "amd64");
  assert.throws(() => assertPackageFlavor({ name: "agent" }, "amd64"), /must declare/);
  assert.throws(() => assertPackageFlavor({ windowsBundledRuntime: false }, "amd64"), /must declare/);
  assert.throws(() => assertPackageFlavor({ windowsBundledRuntime: true }), /legacy runtime behavior/);
});

test("revocation helpers must match the producer declaration and module identity", () => {
  const files = REVOCATION_BINARIES.map(name => name.slice("package/".length));
  assert.equal(expectsRevocationHelpers({ files: [] }), false);
  assert.equal(expectsRevocationHelpers({ files }), true);
  assert.throws(() => expectsRevocationHelpers({ files: files.slice(0, 1) }), /both Windows revocation architectures/);
  const bundled = [...EXPECTED_BINARIES, "package/runtime/amd64/node.exe"];
  assertBinaryEntries([...bundled, ...REVOCATION_BINARIES], "amd64", true);
  assert.throws(() => assertBinaryEntries(bundled, "amd64", true), /required revocation helpers/);
  assert.throws(() => assertBinaryEntries([...bundled, ...REVOCATION_BINARIES], "amd64"), /required revocation helpers/);
  const modulePath = MODULE_PATHS["tokentimer-observed-revocation-windows"];
  const valid = buildInfo().replace(HOST_MODULE, "tokentimer-observed-revocation/cmd/observed-revocation");
  parseBuildInfo(valid, "1.26.10", "amd64", modulePath);
  assert.throws(() => parseBuildInfo(buildInfo(), "1.26.10", "amd64", modulePath), /expected executable family/);
});

test("packaged installer marker must match the selected archive flavor", () => {
  assertInstallerFlavor("$script:RequiresBundledRuntime = $false\r\n");
  assertInstallerFlavor("$script:RequiresBundledRuntime = $true\n", "amd64");
  assert.throws(() => assertInstallerFlavor("$script:RequiresBundledRuntime = $false\n", "amd64"), /differs/);
  assert.throws(() => assertInstallerFlavor("$script:RequiresBundledRuntime = $true\n"), /differs/);
  assert.throws(() => assertInstallerFlavor("# missing\n", "amd64"), /exactly one/);
  assert.throws(() => assertInstallerFlavor("$script:RequiresBundledRuntime = $true\n$script:RequiresBundledRuntime = $false\n", "amd64"), /exactly one/);
});

test("an older generic archive must carry the exact markerless producer installer", () => {
  const legacy = "# installer before bundled runtime support\n";
  assertInstallerFlavor(legacy, null, legacy);
  assert.throws(() => assertInstallerFlavor(legacy + "# modified\n", null, legacy), /differs from its verified producer source/);
  assert.throws(() => assertInstallerFlavor(legacy, null, "$script:RequiresBundledRuntime = $false\n"), /exactly one/);
  assert.throws(() => assertInstallerFlavor(legacy, "amd64", legacy), /exactly one/);
});

test("build metadata refuses vulnerable toolchain or mismatched target", () => {
  assert.equal(parseBuildInfo(buildInfo(), "1.26.10", "amd64", HOST_MODULE).goVersion, "go1.26.10");
  for (const version of ["1.24.13", "1.25.0", "1.26.9"]) {
    assert.throws(() => parseBuildInfo(buildInfo(version), "1.26.10", "amd64", HOST_MODULE), /unexpected Go toolchain/);
  }
  assert.throws(() => parseBuildInfo(buildInfo("1.26.10", "arm64"), "1.26.10", "amd64", HOST_MODULE), /Go architecture/);
  assert.throws(() => parseBuildInfo(buildInfo("1.26.10", "amd64", "linux"), "1.26.10", "amd64", HOST_MODULE), /target Windows/);
  assert.throws(() => parseBuildInfo(buildInfo().replace("CGO_ENABLED=0", "CGO_ENABLED=1"), "1.26.10", "amd64", HOST_MODULE), /pure-Go/);
  assert.throws(() => parseBuildInfo(buildInfo() + "\tbuild\tGOARCH=arm64\n", "1.26.10", "amd64", HOST_MODULE), /Duplicate/);
});

test("correct toolchain and architecture cannot hide a renamed executable from another helper family", () => {
  const chainInfo = buildInfo().replace(HOST_MODULE, MODULE_PATHS["tokentimer-adcs-chain"]);
  parseBuildInfo(chainInfo, "1.26.10", "amd64", MODULE_PATHS["tokentimer-adcs-chain"]);
  assert.throws(() => parseBuildInfo(chainInfo, "1.26.10", "amd64", MODULE_PATHS["tokentimer-adcs-cmc"]), /expected executable family/);
  assert.throws(() => parseBuildInfo(chainInfo, "1.26.10", "amd64", HOST_MODULE), /expected executable family/);
});

test("PE machine header independently verifies the filename architecture", () => {
  for (const [architecture, machine] of [["amd64", 0x8664], ["arm64", 0xaa64]]) {
    const bytes = Buffer.alloc(80);
    bytes.write("MZ"); bytes.writeUInt32LE(64, 0x3c); bytes.write("PE\0\0", 64); bytes.writeUInt16LE(machine, 68);
    assertPeArchitecture(bytes, architecture);
    assert.throws(() => assertPeArchitecture(bytes, architecture === "amd64" ? "arm64" : "amd64"), /PE architecture/);
    bytes.writeUInt32LE(0xffffffff, 0x3c);
    assert.throws(() => assertPeArchitecture(bytes, architecture), /Invalid Windows PE/);
  }
  assert.throws(() => assertPeArchitecture(Buffer.from("not an executable"), "amd64"), /Not a Windows PE/);
});
