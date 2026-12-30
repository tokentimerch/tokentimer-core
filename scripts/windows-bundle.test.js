"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");
const { execFileSync, spawnSync } = require("node:child_process");
const { zip } = require("./test-support/final-package-evidence.cjs");
const { VERSION, RUNTIMES, digest, buildWindowsArchives, readGenericArchive, writeDeterministicArchive } =
  require("../packages/agent/scripts/windows-runtime-package.js");
const bundle = require("./windows-bundle.cjs");

const PY = process.platform === "win32" ? "python" : "python3";
const ARCH = "amd64";
const SHA = "a".repeat(40);
const EXE_NAMES = ["tokentimer-agent-host", "tokentimer-adcs-chain", "tokentimer-adcs-cmc", "tokentimer-observed-revocation-windows"]
  .flatMap(family => ["amd64", "arm64"].map(target => `package/bin/${family}-${target}.exe`));
const REQUIRED = [
  "package/package.json", "package/LICENSE", "package/README.md", "package/bin/tokentimer-agent.js", "package/src/index.js",
  "package/scripts/install-agent.ps1", "package/src/acme/windows-command.ps1", "package/src/windows-material/connector.ps1",
  "package/src/windows-cert-store/find-predecessor.ps1", "package/src/windows-cert-store/inspect-pending-request.ps1",
  "package/src/windows-cert-store/inspect-store.ps1", "package/runtime/LICENSE", "package/runtime/manifest.json",
];
const hasGo = spawnSync("go", ["version"]).status === 0;
const hasPython = spawnSync(PY, ["--version"]).status === 0;

function scratch(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// Synthetic node.exe and ZIP. The pinned digests are replaced for the test only.
function fixtureZip(dir, pin, upstream, executable) {
  const prefix = `node-v${VERSION}-win-${upstream}`;
  const archive = zip([[`${prefix}/node.exe`, executable], [`${prefix}/LICENSE`, "fixture license"]]);
  fs.writeFileSync(path.join(dir, `${prefix}.zip`), archive);
  pin.zipSha256 = digest(archive);
  pin.sha256 = digest(executable);
}

function packageFiles() {
  const files = new Map([
    ["package/package.json", Buffer.from(JSON.stringify({ name: "@tokentimer/agent", private: true, version: "0.0.0" }))],
    ["package/scripts/install-agent.ps1", Buffer.from("$script:RequiresBundledRuntime = $false\n")],
    ["package/src/index.js", Buffer.from("module.exports = {};\n")],
  ]);
  for (const name of REQUIRED) if (!files.has(name)) files.set(name, Buffer.from(`fixture ${name}\n`));
  for (const name of EXE_NAMES) files.set(name, Buffer.from(`fixture ${name}`));
  return files;
}

function writeGeneric(dir, files, mtime) {
  const root = path.join(dir, "generic");
  for (const [name, bytes] of files) {
    const target = path.join(dir, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
    fs.utimesSync(target, mtime, mtime);
  }
  fs.mkdirSync(root, { recursive: true });
  const archive = path.join(root, `tokentimer-agent-0.0.0.tgz`);
  execFileSync("tar", ["-czf", archive, "-C", dir, "package"], { timeout: 20000 });
  return archive;
}

// The pinned digests are replaced only for the duration of one test.
function withPins(t) {
  const original = Object.fromEntries(Object.entries(RUNTIMES).map(([key, pin]) => [key, { ...pin }]));
  t.after(() => {
    for (const key of Object.keys(original)) Object.assign(RUNTIMES[key], original[key]);
  });
}

function tarEntryNames(tar) {
  const names = [];
  for (let offset = 0; offset + 512 <= tar.length;) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) break;
    const name = header.toString("utf8", 0, 100).replace(/\0[\s\S]*$/, "");
    const prefix = header.toString("utf8", 345, 500).replace(/\0[\s\S]*$/, "");
    names.push(prefix ? `${prefix}/${name}` : name);
    const size = Number.parseInt(header.toString("latin1", 124, 135), 8);
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return names;
}

test("two builds from different inputs and times produce the same uncompressed tar and .tgz digest", t => {
  withPins(t);
  const zipDir = scratch(t, "tt-bundle-zip-");
  fixtureZip(zipDir, RUNTIMES.amd64, "x64", Buffer.from("node executable fixture"));
  const outputs = [];
  for (const mtime of [new Date("2020-01-01T00:00:00Z"), new Date("2026-06-01T12:34:56Z")]) {
    const dir = scratch(t, "tt-bundle-build-");
    const generic = writeGeneric(dir, packageFiles(), mtime);
    const out = path.join(dir, "out");
    fs.mkdirSync(out);
    const [result] = buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: [ARCH] });
    outputs.push({ result, tar: zlib.gunzipSync(fs.readFileSync(result.archive)) });
  }
  assert.equal(outputs[0].result.sha256, outputs[1].result.sha256);
  assert.ok(outputs[0].tar.equals(outputs[1].tar));
  assert.equal(outputs[0].result.archive.endsWith("tokentimer-agent-0.0.0-windows-amd64.tgz"), true);
  const gzip = fs.readFileSync(outputs[0].result.archive);
  assert.deepEqual([...gzip.subarray(4, 8)], [0, 0, 0, 0], "gzip mtime is zero");
  assert.equal(gzip[3], 0, "gzip header carries no file name");
  // Every header is root-owned, has zero timestamps and no owner names.
  for (let offset = 0; offset + 512 <= outputs[0].tar.length;) {
    const header = outputs[0].tar.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) break;
    assert.equal(header.toString("latin1", 108, 116), "0000000\0");
    assert.equal(header.toString("latin1", 116, 124), "0000000\0");
    assert.equal(header.toString("latin1", 136, 148), "00000000000\0");
    assert.equal(header.toString("latin1", 265, 297).replace(/\0.*$/, ""), "");
    const size = Number.parseInt(header.toString("latin1", 124, 135), 8);
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  assert.equal(outputs[0].tar.length % 10240, 0);
});

test("the packaged amd64 archive keeps the runtime and bundled flag and has sorted entries", t => {
  withPins(t);
  const zipDir = scratch(t, "tt-bundle-zip-");
  const executable = Buffer.from("node executable fixture");
  fixtureZip(zipDir, RUNTIMES.amd64, "x64", executable);
  const dir = scratch(t, "tt-bundle-build-");
  const generic = writeGeneric(dir, packageFiles(), new Date("2024-01-01T00:00:00Z"));
  const out = path.join(dir, "out");
  fs.mkdirSync(out);
  buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: [ARCH] });
  const files = readGenericArchive(fs.readFileSync(path.join(out, "tokentimer-agent-0.0.0-windows-amd64.tgz")));
  assert.deepEqual(files.get("package/runtime/amd64/node.exe"), executable);
  assert.equal(files.get("package/runtime/LICENSE").toString("utf8"), "fixture license");
  assert.deepEqual(JSON.parse(files.get("package/runtime/manifest.json")), {
    version: VERSION, architecture: ARCH, path: "runtime/amd64/node.exe", sha256: digest(executable),
  });
  assert.equal(JSON.parse(files.get("package/package.json")).windowsBundledRuntime, true);
  const names = [...files.keys()];
  assert.deepEqual(names, [...names].sort());
});

test("the amd64-only option never reads the arm64 ZIP and rejects bad architecture lists", t => {
  withPins(t);
  const zipDir = scratch(t, "tt-bundle-zip-");
  fixtureZip(zipDir, RUNTIMES.amd64, "x64", Buffer.from("amd64 fixture"));
  const dir = scratch(t, "tt-bundle-build-");
  const generic = writeGeneric(dir, packageFiles(), new Date("2024-01-01T00:00:00Z"));
  const out = path.join(dir, "out");
  fs.mkdirSync(out);
  assert.deepEqual(buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: [ARCH] }).map(item => item.architecture), [ARCH]);
  assert.throws(() => buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: [] }), /non-empty/);
  assert.throws(() => buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: ["amd64", "amd64"] }), /unique/);
  assert.throws(() => buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: ["mips"] }), /known/);
});

test("a wrong Node ZIP digest and an unsupported generic entry fail before any output", t => {
  const zipDir = scratch(t, "tt-bundle-zip-");
  fs.writeFileSync(path.join(zipDir, `node-v${VERSION}-win-x64.zip`), "tampered");
  const out = scratch(t, "tt-bundle-out-");
  assert.throws(() => buildWindowsArchives(path.join(zipDir, "unused.tgz"), zipDir, out, "0.0.0", { architectures: [ARCH] }),
    /Node archive checksum mismatch/);
  assert.deepEqual(fs.readdirSync(out), []);
});

test("long paths use the ustar prefix and unsplittable paths fail clearly", () => {
  const long = `package/${"d".repeat(60)}/${"e".repeat(60)}/file.txt`;
  const tar = zlib.gunzipSync(writeDeterministicArchive(new Map([["package/package.json", Buffer.from("{}")], [long, Buffer.from("x")]])));
  assert.ok(tarEntryNames(tar).includes(long), "the ustar prefix and name reassemble to the full path");
  assert.throws(() => writeDeterministicArchive(new Map([["package/package.json", Buffer.from("{}")], [`package/${"f".repeat(200)}`, Buffer.from("x")]])),
    /cannot be stored in a ustar header/);
});

test("the Node download refuses any non-HTTPS URL", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-bundle-https-"));
  try {
    await assert.rejects(bundle.fetchVerified("http://example.invalid/node.zip", path.join(dir, "node.zip"), "a".repeat(64)), /HTTPS/);
    assert.deepEqual(fs.readdirSync(dir), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("the CLI parser requires values and rejects unknown arguments", () => {
  assert.deepEqual(bundle.parseArgs(["fetch", "--out", "d", "--verify-node-release"]), { command: "fetch", flags: { out: "d", "verify-node-release": true } });
  assert.throws(() => bundle.parseArgs(["fetch", "--out"]), /requires a value/);
  assert.throws(() => bundle.parseArgs(["fetch", "stray"]), /unexpected argument/);
});

test("the pinned tool and Node versions match the reviewed workflow digests", () => {
  assert.equal(bundle.NODE_ZIP.sha256, RUNTIMES.amd64.zipSha256);
  assert.equal(bundle.TOOLS.linux.syft.sha256, "1c2493cfcf52d3367d6cb25780d9190c111c2219c34c820574c43e8bae15c528");
  assert.equal(bundle.TOOLS.linux.syft.binarySha256, "20572660f157af9f9bd4db5541e89f306ad108cdec0376eabd7d682ed98cbf2d");
  assert.equal(bundle.TOOLS.linux.cyclonedx.sha256, "bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746");
  assert.equal(bundle.TOOLS.win32.cyclonedx.sha256, "9b360974c41a5d612eb026fb5e3bb1fa28e08865f7a4f915665b8bc94bd3bc31");
  assert.equal(bundle.TOOLS.win32.syft.binarySha256, "ea9deaf53c9ddb3bdaa23b76c70ad5182b45e98dd2ea1ffc599776ca15819e20");
});

test("check refuses a tampered archive, checksum, inventory or runtime", { skip: !process.env.CI && (!hasGo || !hasPython) }, t => {
  withPins(t);
  const zipDir = scratch(t, "tt-bundle-zip-");
  const executable = Buffer.from("node executable fixture");
  fixtureZip(zipDir, RUNTIMES.amd64, "x64", executable);
  const dir = scratch(t, "tt-bundle-set-");
  const generic = writeGeneric(dir, packageFiles(), new Date("2024-01-01T00:00:00Z"));
  const out = path.join(dir, "out");
  fs.mkdirSync(out);
  const [{ archive }] = buildWindowsArchives(generic, zipDir, out, "0.0.0", { architectures: [ARCH] });
  const sbom = path.join(out, "tokentimer-agent-0.0.0-windows-amd64.cdx.json");
  fs.writeFileSync(sbom, JSON.stringify(syntheticSbom(readGenericArchive(fs.readFileSync(archive)), executable)));
  const inventory = path.join(out, "tokentimer-agent-0.0.0-windows-amd64.inventory.json");
  const inventoryTool = path.join(__dirname, "agent-release-inventory");
  execFileSync("go", ["run", ".", "--archive", archive, "--sbom", sbom, "--version", "0.0.0", "--architecture", ARCH,
    "--source-commit", SHA, "--out", inventory], { cwd: inventoryTool, timeout: 120000 });
  fs.writeFileSync(path.join(out, "tokentimer-agent-0.0.0-windows-amd64.tgz.sha256"),
    `${digest(fs.readFileSync(archive))}  tokentimer-agent-0.0.0-windows-amd64.tgz\n`);

  const check = () => bundle.checkBundle({ dir: out, version: "0.0.0", sourceCommit: SHA, runtimeSha256: digest(executable) });
  assert.equal(check().status, "passed");
  assert.throws(() => bundle.checkBundle({ dir: out, version: "0.0.0", sourceCommit: SHA, runtimeSha256: "0".repeat(64) }), /runtime digest mismatch/);
  const original = fs.readFileSync(archive);
  const changed = Buffer.from(original);
  changed[Math.floor(changed.length / 2)] ^= 0x01;
  fs.writeFileSync(archive, changed);
  assert.throws(check, /checksum file does not match/);
  fs.writeFileSync(archive, original);
  const tampered = JSON.parse(fs.readFileSync(inventory, "utf8"));
  tampered.files[0].sha256 = "0".repeat(64);
  fs.writeFileSync(inventory, JSON.stringify(tampered, null, 2) + "\n");
  assert.throws(check, /mismatch/);
});

// A CycloneDX document that names every packaged executable and the Node license.
function syntheticSbom(files, executable) {
  const hash = bytes => ({ alg: "SHA-256", content: digest(bytes) });
  const components = [...files.keys()].filter(name => name.endsWith(".exe")).map(name => ({
    type: "file", name: path.posix.basename(name), hashes: [hash(files.get(name))],
  }));
  components.push({ type: "application", name: "node", version: VERSION, hashes: [hash(executable)],
    licenses: [{ license: { name: "Node.js" } }] });
  return { bomFormat: "CycloneDX", specVersion: "1.6", version: 1, components };
}
