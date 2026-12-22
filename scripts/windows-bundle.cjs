#!/usr/bin/env node
"use strict";

// Fetch, describe and check the unsigned Windows amd64 agent bundle. Only
// built-in modules are used. Every download is HTTPS and SHA-256 checked before
// use; every mismatch fails with no fallback.
//
//   node scripts/windows-bundle.cjs fetch --out DIR [--verify-node-release]
//   node scripts/windows-bundle.cjs describe --archive FILE --sha256 HEX --inputs DIR --source-commit HEX --out DIR
//   node scripts/windows-bundle.cjs check --dir DIR --version V --source-commit HEX

const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { VERSION, RUNTIMES, readGenericArchive } = require("../packages/agent/scripts/windows-runtime-package.js");

const ROOT = path.resolve(__dirname, "..");
const MAX_DOWNLOAD = 256 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const PYTHON = process.platform === "win32" ? "python" : "python3";
const SYSTEM_TAR = process.platform === "win32"
  ? path.join(process.env.SystemRoot || "C:\\Windows", "System32", "tar.exe")
  : "tar";
const SHA256 = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;

const NODE_ZIP = Object.freeze({
  name: `node-v${VERSION}-win-x64.zip`,
  url: `https://nodejs.org/dist/v${VERSION}/node-v${VERSION}-win-x64.zip`,
  sha256: RUNTIMES.amd64.zipSha256,
});
// Same keyring pin and SHASUMS source as the signing preflight workflow.
const NODE_RELEASE = Object.freeze({
  keyring: { url: "https://raw.githubusercontent.com/nodejs/release-keys/481637f813e912c4aa3622d7964ab426c97b8e8d/gpg/pubring.kbx", sha256: "610b8d249da3d5733f5a128def2dd0294dbbf5b5713e6ca2529db8db419dee00" },
  shasums: `https://nodejs.org/dist/v${VERSION}/SHASUMS256.txt.asc`,
});
// Archive digests and extracted-binary digests are the values reviewed in the
// signing preflight (Linux) and signing pilot (Windows) scripts.
const TOOLS = Object.freeze({
  linux: Object.freeze({
    syft: { url: "https://github.com/anchore/syft/releases/download/v1.56.0/syft_1.56.0_linux_amd64.tar.gz", sha256: "1c2493cfcf52d3367d6cb25780d9190c111c2219c34c820574c43e8bae15c528", member: "syft", file: "syft", binarySha256: "20572660f157af9f9bd4db5541e89f306ad108cdec0376eabd7d682ed98cbf2d" },
    cyclonedx: { url: "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.1/cyclonedx-linux-x64", sha256: "bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746", file: "cyclonedx" },
  }),
  win32: Object.freeze({
    syft: { url: "https://github.com/anchore/syft/releases/download/v1.56.0/syft_1.56.0_windows_amd64.zip", sha256: "c4cd2846dc0128e29a947bc6f56e1e5ef01707275b0e58590fbe48105198661d", member: "syft.exe", file: "syft.exe", binarySha256: "ea9deaf53c9ddb3bdaa23b76c70ad5182b45e98dd2ea1ffc599776ca15819e20" },
    cyclonedx: { url: "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.1/cyclonedx-win-x64.exe", sha256: "9b360974c41a5d612eb026fb5e3bb1fa28e08865f7a4f915665b8bc94bd3bc31", file: "cyclonedx.exe" },
  }),
});

function fail(message) { throw new Error(message); }
function sha256(bytes) { return crypto.createHash("sha256").update(bytes).digest("hex"); }
function bundleName(version) { return `tokentimer-agent-${version}-windows-amd64`; }
function currentTools() {
  if (process.arch !== "x64" || !Object.hasOwn(TOOLS, process.platform)) fail("fetch supports only linux x64 and windows x64");
  return TOOLS[process.platform];
}

function requestBytes(url, limit, redirects = 0) {
  return new Promise((resolve, reject) => {
    let parsed;
    try { parsed = new URL(url); } catch { return reject(new Error("invalid download URL")); }
    if (parsed.protocol !== "https:") return reject(new Error("downloads must use HTTPS"));
    const request = https.get(parsed, { headers: { "user-agent": "tokentimer-windows-bundle" } }, response => {
      const status = response.statusCode || 0;
      if (status >= 300 && status < 400 && response.headers.location) {
        response.resume();
        if (redirects >= MAX_REDIRECTS) return reject(new Error("too many redirects"));
        return resolve(requestBytes(new URL(response.headers.location, parsed).toString(), limit, redirects + 1));
      }
      if (status !== 200) { response.resume(); return reject(new Error(`download failed with HTTP ${status}`)); }
      const chunks = [];
      let total = 0;
      response.on("data", chunk => {
        total += chunk.length;
        if (total > limit) { request.destroy(new Error("download exceeds size limit")); return; }
        chunks.push(chunk);
      });
      response.on("end", () => resolve(Buffer.concat(chunks)));
      response.on("error", reject);
    });
    request.on("error", reject);
  });
}

// Downloads to a temporary name and renames only after the digest matches.
async function fetchVerified(url, destination, expectedSha256, limit = MAX_DOWNLOAD) {
  if (!SHA256.test(expectedSha256)) fail("expected digest must be lowercase SHA-256");
  if (fs.existsSync(destination) && sha256(fs.readFileSync(destination)) === expectedSha256) return destination;
  const bytes = await requestBytes(url, limit);
  if (sha256(bytes) !== expectedSha256) fail(`digest mismatch for ${path.basename(destination)}`);
  const partial = `${destination}.${process.pid}.part`;
  fs.writeFileSync(partial, bytes, { flag: "wx" });
  fs.renameSync(partial, destination);
  return destination;
}

function runTool(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 * 1024 * 1024, ...options });
  if (result.error || result.status !== 0) {
    const detail = (result.stderr || result.error?.message || "").trim().split(/\r?\n/).slice(-5).join(" | ");
    fail(`${path.basename(command)} failed: ${detail}`);
  }
  return result.stdout;
}

// Extracts one member with the system tar and checks the pinned binary digest.
function extractPinnedTool(archive, tool, out) {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-bundle-tool-"));
  try {
    const target = path.join(out, tool.file);
    runTool(SYSTEM_TAR, archive.endsWith(".zip")
      ? ["-xf", archive, "-C", scratch, tool.member]
      : ["-xzf", archive, "-C", scratch, tool.member]);
    const source = path.join(scratch, tool.member || path.basename(archive));
    const bytes = fs.readFileSync(source);
    if (sha256(bytes) !== tool.binarySha256) fail(`pinned binary digest mismatch: ${tool.file}`);
    fs.writeFileSync(`${target}.${process.pid}.part`, bytes, { flag: "wx", mode: 0o755 });
    fs.renameSync(`${target}.${process.pid}.part`, target);
    return target;
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
}

async function verifyNodeRelease(out) {
  if (process.platform !== "linux") fail("--verify-node-release runs on Linux only (gpgv)");
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-bundle-node-"));
  try {
    const keyring = path.join(scratch, "node-release-keys.kbx");
    const signature = path.join(scratch, "SHASUMS256.txt.asc");
    const shasums = path.join(scratch, "SHASUMS256.txt");
    await fetchVerified(NODE_RELEASE.keyring.url, keyring, NODE_RELEASE.keyring.sha256);
    fs.writeFileSync(signature, await requestBytes(NODE_RELEASE.shasums, 1024 * 1024));
    runTool("gpgv", ["--keyring", keyring, "--output", shasums, signature]);
    const lines = fs.readFileSync(shasums, "utf8").split(/\r?\n/);
    const wanted = `${NODE_ZIP.sha256}  ${NODE_ZIP.name}`;
    if (lines.filter(line => line === wanted).length !== 1) fail("signed SHASUMS256 lacks the pinned Node ZIP line");
    return out;
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
}

async function fetchBundle({ out, verifyRelease }) {
  const tools = currentTools();
  fs.mkdirSync(out, { recursive: true });
  if (verifyRelease) await verifyNodeRelease(out);
  await fetchVerified(NODE_ZIP.url, path.join(out, NODE_ZIP.name), NODE_ZIP.sha256);
  for (const tool of Object.values(tools)) {
    const archive = path.join(out, path.basename(tool.url));
    await fetchVerified(tool.url, archive, tool.sha256, 128 * 1024 * 1024);
    if (tool.member) extractPinnedTool(archive, tool, out);
    else {
      const bytes = fs.readFileSync(archive);
      if (sha256(bytes) !== tool.sha256) fail(`digest mismatch for ${tool.file}`);
      fs.writeFileSync(path.join(out, tool.file), bytes, { mode: 0o755 });
    }
    fs.rmSync(archive, { force: true });
  }
  return { out, node: NODE_ZIP.name, tools: Object.values(tools).map(tool => tool.file) };
}

function readRegularFile(file, limit) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size <= 0 || stat.size > limit) fail(`input must be a bounded regular file: ${path.basename(file)}`);
  return fs.readFileSync(file);
}

function pythonBinding(args) {
  return runTool(PYTHON, ["-I", path.join(ROOT, "scripts", "windows-release-artifact-binding.py"), ...args]).trim();
}

function inventoryTool(args) {
  runTool("go", ["run", ".", ...args], { cwd: path.join(ROOT, "scripts", "agent-release-inventory") });
}

// On Windows the generator only accepts a protected pilot stage created by the
// existing helper (under RUNNER_TEMP, or LocalAppData when RUNNER_TEMP fails its
// ownership check). The SBOM is written there and copied out, then the stage is removed.
function windowsStage() {
  const pwsh = process.env.PILOT_PWSH;
  const runnerTemp = process.env.RUNNER_TEMP;
  if (!pwsh || !runnerTemp) fail("describe on Windows needs PILOT_PWSH and RUNNER_TEMP for the protected signing stage");
  const helper = path.join(ROOT, "scripts", "windows-signing-pilot-stage.ps1");
  return runTool(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", helper, "-RunnerTemp", runnerTemp]).trim().split(/\r?\n/).pop();
}

function describeBundle({ archive, sha256: expectedSha, inputs, sourceCommit, out }) {
  if (!SHA256.test(expectedSha || "") || !COMMIT.test(sourceCommit || "")) fail("--sha256 and --source-commit must be lowercase hex");
  const archiveName = path.basename(archive);
  const match = /^tokentimer-agent-(.+)-windows-amd64\.tgz$/.exec(archiveName);
  if (!match || !VERSION_PATTERN.test(match[1])) fail("archive must be tokentimer-agent-V-windows-amd64.tgz");
  const version = match[1];
  const base = bundleName(version);
  const archiveBytes = readRegularFile(path.resolve(archive), 128 * 1024 * 1024);
  if (sha256(archiveBytes) !== expectedSha) fail("archive digest mismatch");
  const tools = currentTools();
  const inputDir = path.resolve(inputs);
  const nodeZip = path.join(inputDir, NODE_ZIP.name);
  const syft = path.join(inputDir, tools.syft.file);
  const cyclonedx = path.join(inputDir, tools.cyclonedx.file);
  const outDir = path.resolve(out);
  fs.mkdirSync(outDir, { recursive: true, mode: 0o755 });
  const sbomName = `${base}.cdx.json`;
  const inventoryName = `${base}.inventory.json`;
  for (const name of [sbomName, inventoryName]) {
    if (fs.existsSync(path.join(outDir, name))) fail(`refusing to overwrite ${name}`);
  }

  const archivePath = path.resolve(archive);
  const sbomFinal = path.join(outDir, sbomName);
  const generatorArgs = ["-I", path.join(ROOT, "scripts", "agent-sbom-generate.py"),
    "--archive", archivePath, "--archive-sha256", expectedSha, "--node-zip", nodeZip,
    "--architecture", "amd64",
    "--syft", syft, "--syft-sha256", tools.syft.binarySha256,
    "--validator", cyclonedx, "--validator-sha256", tools.cyclonedx.sha256];
  if (process.platform === "win32") {
    const stage = windowsStage();
    try {
      const staged = path.join(stage, sbomName);
      runTool(PYTHON, [...generatorArgs, "--windows-stage", stage, "--out", staged]);
      fs.copyFileSync(staged, sbomFinal, fs.constants.COPYFILE_EXCL);
    } finally { fs.rmSync(stage, { recursive: true, force: true }); }
  } else {
    runTool(PYTHON, [...generatorArgs, "--out", sbomFinal]);
  }
  const inventoryFinal = path.join(outDir, inventoryName);
  inventoryTool(["--archive", archivePath, "--sbom", sbomFinal, "--version", version, "--architecture", "amd64",
    "--source-commit", sourceCommit, "--out", inventoryFinal]);
  const digest = pythonBinding(["--archive", archivePath, "--archive-sha256", expectedSha, "--sbom", sbomFinal,
    "--inventory", inventoryFinal, "--version", version, "--architecture", "amd64", "--source-commit", sourceCommit]);
  if (!SHA256.test(digest) || digest !== sha256(fs.readFileSync(inventoryFinal))) fail("inventory binding digest mismatch");
  return { inventorySha256: digest, sbom: sbomName, inventory: inventoryName };
}

function checkBundle({ dir, version, sourceCommit, runtimeSha256 = RUNTIMES.amd64.sha256 }) {
  if (!VERSION_PATTERN.test(version || "") || !COMMIT.test(sourceCommit || "")) fail("--version and --source-commit are required");
  const base = bundleName(version);
  const root = path.resolve(dir);
  const archiveName = `${base}.tgz`;
  const archiveBytes = readRegularFile(path.join(root, archiveName), 128 * 1024 * 1024);
  const archiveSha = sha256(archiveBytes);
  const checksumText = readRegularFile(path.join(root, `${archiveName}.sha256`), 256).toString("utf8");
  if (checksumText !== `${archiveSha}  ${archiveName}\n`) fail("checksum file does not match the archive");
  const sbomPath = path.join(root, `${base}.cdx.json`);
  const inventoryPath = path.join(root, `${base}.inventory.json`);
  const bindingDigest = pythonBinding(["--archive", path.join(root, archiveName), "--archive-sha256", archiveSha,
    "--sbom", sbomPath, "--inventory", inventoryPath, "--version", version, "--architecture", "amd64",
    "--source-commit", sourceCommit]);
  if (bindingDigest !== sha256(readRegularFile(inventoryPath, 16 * 1024 * 1024))) fail("inventory binding digest mismatch");
  const files = readGenericArchive(archiveBytes);
  const packageJson = JSON.parse(files.get("package/package.json").toString("utf8"));
  if (packageJson.version !== version || packageJson.windowsBundledRuntime !== true) fail("archive is not the bundled package for this version");
  const runtime = files.get("package/runtime/amd64/node.exe");
  if (!runtime || sha256(runtime) !== runtimeSha256) fail("packaged amd64 runtime digest mismatch");
  return { status: "passed", archiveSha256: archiveSha, inventorySha256: bindingDigest };
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const flags = {};
  const booleans = new Set(["verify-node-release"]);
  for (let i = 0; i < rest.length; i += 1) {
    const name = rest[i];
    if (!name.startsWith("--")) fail(`unexpected argument: ${name}`);
    const key = name.slice(2);
    if (booleans.has(key)) { flags[key] = true; continue; }
    if (rest[i + 1] === undefined || rest[i + 1].startsWith("--")) fail(`${name} requires a value`);
    flags[key] = rest[++i];
  }
  return { command, flags };
}

async function main(argv = process.argv.slice(2)) {
  const { command, flags } = parseArgs(argv);
  if (command === "fetch") {
    if (!flags.out) fail("fetch requires --out");
    return fetchBundle({ out: path.resolve(flags.out), verifyRelease: Boolean(flags["verify-node-release"]) });
  }
  if (command === "describe") {
    for (const key of ["archive", "sha256", "inputs", "source-commit", "out"]) if (!flags[key]) fail(`describe requires --${key}`);
    return describeBundle({ archive: flags.archive, sha256: flags.sha256, inputs: flags.inputs, sourceCommit: flags["source-commit"], out: flags.out });
  }
  if (command === "check") {
    for (const key of ["dir", "version", "source-commit"]) if (!flags[key]) fail(`check requires --${key}`);
    return checkBundle({ dir: flags.dir, version: flags.version, sourceCommit: flags["source-commit"] });
  }
  fail("usage: windows-bundle.cjs fetch|describe|check (see file header)");
}

module.exports = { main, parseArgs, checkBundle, describeBundle, fetchVerified, TOOLS, NODE_ZIP, bundleName };

if (require.main === module) {
  main().then(result => {
    if (result !== undefined) process.stdout.write(JSON.stringify(result) + "\n");
  }).catch(error => {
    process.stderr.write(`windows-bundle: ${error.message}\n`);
    process.exitCode = 1;
  });
}
