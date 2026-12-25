"use strict";

// The pinned ZIP digests are published by the Node.js release project.
// Update both the ZIP and executable digests when upgrading Node.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const { spawnSync } = require("node:child_process");
const { readAndValidateManifest, renderGeneratedModule } = require("./build-qualified-capabilities");

const VERSION = "24.22.3";
const RUNTIMES = Object.freeze({
  amd64: { upstream: "x64", zipSha256: "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f", sha256: "86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6" },
  arm64: { upstream: "arm64", zipSha256: "b3cc74a295b39d4f273271e96f58c06dd2b35757ca12abec64c7d0598b434f14", sha256: "172e320db179ce416fc012b96b9917dacfb442beb081de57c4deaed7b5a24644" },
});
/** Entries operators run directly after extracting the tarball. */
const EXECUTABLE_TARBALL_ENTRIES = Object.freeze([
  "package/scripts/install-agent.sh",
  "package/bin/tokentimer-observed-revocation-linux-amd64",
  "package/bin/tokentimer-observed-revocation-linux-arm64",
]);
const MAX_TAR_BYTES = 256 * 1024 * 1024;
const TAR_BLOCK = 512;
const TAR_RECORD = 10240;

function digest(bytes) { return crypto.createHash("sha256").update(bytes).digest("hex"); }
function run(command, args, options = {}) {
  const result = spawnSync(command, args, { maxBuffer: 128 * 1024 * 1024, ...options });
  if (result.error || result.status !== 0) throw new Error(`${command} failed: ${result.error?.message || String(result.stderr)}`);
  return result.stdout;
}
function extractZipEntry(zip, entry) {
  if (process.platform === "win32") return run("tar", ["-xOf", zip, entry]);
  return run("unzip", ["-p", zip, entry]);
}

function parseOctal(header, start, length) {
  const text = header.toString("latin1", start, start + length).replace(/\0[\s\S]*$/, "").trim();
  if (!/^[0-7]*$/.test(text)) throw new Error("Invalid octal field in generic archive");
  return text ? Number.parseInt(text, 8) : 0;
}

/**
 * Reads a generic npm-style ustar archive entirely in memory. Only regular
 * files and directories below "package/" are accepted; pax, GNU long-name and
 * link entries fail so that no metadata is silently dropped.
 * @returns {Map<string, Buffer>} file contents keyed by archive path
 */
function readGenericArchive(archive) {
  const tar = zlib.gunzipSync(archive, { maxOutputLength: MAX_TAR_BYTES });
  const files = new Map();
  const lowerNames = new Set();
  let offset = 0;
  while (offset + TAR_BLOCK <= tar.length) {
    const header = tar.subarray(offset, offset + TAR_BLOCK);
    if (header.every(byte => byte === 0)) break;
    const expected = parseOctal(header, 148, 8);
    const actual = header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
    if (actual !== expected) throw new Error("Generic archive header checksum mismatch");
    const magic = header.toString("latin1", 257, 263);
    const name = header.toString("utf8", 0, 100).replace(/\0[\s\S]*$/, "");
    const prefix = magic === "ustar\0" ? header.toString("utf8", 345, 500).replace(/\0[\s\S]*$/, "") : "";
    const size = parseOctal(header, 124, 12);
    const type = header[156] === 0 ? "0" : String.fromCharCode(header[156]);
    offset += TAR_BLOCK;
    if (offset + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK > tar.length) throw new Error("Truncated generic archive entry");
    const data = tar.subarray(offset, offset + size);
    offset += Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;
    if (type !== "0" && type !== "5") throw new Error(`Unsupported entry type in generic archive: ${JSON.stringify(type)}`);
    const entry = (prefix ? `${prefix}/${name}` : name).replace(/\/$/, "");
    const parts = entry.split("/");
    if (parts[0] !== "package" || parts.some(part => !/^[A-Za-z0-9._-]+$/.test(part) || part === "." || part === "..")) {
      throw new Error(`Unsafe generic archive path: ${JSON.stringify(entry)}`);
    }
    if (lowerNames.has(entry.toLowerCase())) throw new Error(`Duplicate generic archive path: ${entry}`);
    lowerNames.add(entry.toLowerCase());
    if (type === "0") files.set(entry, Buffer.from(data));
  }
  if (!files.has("package/package.json")) throw new Error("Generic archive lacks package/package.json");
  return files;
}

function markBundledPackage(packageRoot) {
  const filename = path.join(packageRoot, "package.json");
  const metadata = JSON.parse(fs.readFileSync(filename, "utf8"));
  if (Object.hasOwn(metadata, "windowsBundledRuntime")) throw new Error("Generic package already declares a Windows runtime flavor");
  metadata.windowsBundledRuntime = true;
  fs.writeFileSync(filename, JSON.stringify(metadata, null, 2) + "\n");
}
function markBundledInstaller(packageRoot) {
  const filename = path.join(packageRoot, "scripts", "install-agent.ps1");
  const source = fs.readFileSync(filename, "utf8");
  const markers = source.match(/^\$script:RequiresBundledRuntime = \$(?:true|false)\r?$/gm) || [];
  if (markers.length !== 1 || markers[0].trimEnd() !== "$script:RequiresBundledRuntime = $false") {
    throw new Error("Generic installer must contain exactly one false bundled-runtime marker");
  }
  fs.writeFileSync(filename, source.replace(markers[0], markers[0].replace("$false", "$true")));
}
const WINDOWS_STORE_QUALIFICATION_PROFILES = Object.freeze({
  "adcs-iis": Object.freeze(["windows-store-only-adcs-v1", "windows-store-iis-consumers-v1"]),
  "adcs-proof-only": Object.freeze(["windows-store-only-adcs-v1", "adcs-store-proof-only-v1"]),
  "acme-store": Object.freeze(["windows-store-only-acme-v1"]),
  "store-release-candidate": Object.freeze([
    "windows-store-only-adcs-v1",
    "adcs-store-proof-only-v1",
    "windows-store-only-acme-v1",
    "windows-store-iis-consumers-v1",
  ]),
});
const storeQualificationCapabilities = new Set(Object.values(WINDOWS_STORE_QUALIFICATION_PROFILES).flat());

function compileWindowsStoreQualification(packageRoot, profile) {
  const directory = path.join(packageRoot, "src", "capabilities");
  const input = path.join(directory, "qualified-capabilities.json");
  const qualified = readAndValidateManifest(input);
  const profileCapabilities = WINDOWS_STORE_QUALIFICATION_PROFILES[profile];
  // Generic archives may already advertise Store capabilities. Drop every
  // Store capability, including ones outside this profile, then append the
  // profile once so a rebuilt archive cannot stack or duplicate them.
  const retained = qualified.filter(capability => !storeQualificationCapabilities.has(capability));
  const manifest = JSON.parse(fs.readFileSync(input, "utf8"));
  manifest.qualified = [...retained, ...profileCapabilities];
  fs.writeFileSync(input, JSON.stringify(manifest, null, 2) + "\n");
  const generated = renderGeneratedModule(readAndValidateManifest(input));
  fs.writeFileSync(path.join(directory, "qualified-capabilities.generated.js"), generated);
}

// ustar stores a name in 100 bytes, or splits it at a "/" into a 155-byte prefix
// plus a 100-byte name. Paths that fit neither form are refused.
function ustarName(name) {
  const bytes = Buffer.from(name, "utf8");
  if (bytes.length <= 100) return { name: bytes, prefix: Buffer.alloc(0) };
  for (let slash = bytes.indexOf(0x2f); slash > 0; slash = bytes.indexOf(0x2f, slash + 1)) {
    const prefix = bytes.subarray(0, slash);
    const rest = bytes.subarray(slash + 1);
    if (prefix.length <= 155 && rest.length > 0 && rest.length <= 100) return { name: rest, prefix };
  }
  throw new Error(`Archive path cannot be stored in a ustar header: ${name}`);
}

function octal(value, width) { return value.toString(8).padStart(width - 1, "0") + "\0"; }

function tarHeader(name, { directory, mode, size }) {
  const { name: short, prefix } = ustarName(directory ? `${name}/` : name);
  const header = Buffer.alloc(TAR_BLOCK);
  short.copy(header, 0);
  header.write(octal(mode, 8), 100, 8, "ascii");
  header.write(octal(0, 8), 108, 8, "ascii");
  header.write(octal(0, 8), 116, 8, "ascii");
  header.write(octal(size, 12), 124, 12, "ascii");
  header.write(octal(0, 12), 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write(directory ? "5" : "0", 156, 1, "ascii");
  header.write("ustar\0" + "00", 257, 8, "latin1");
  prefix.copy(header, 345);
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return header;
}

/**
 * Writes a tar with sorted entries, zero timestamps, root ownership and fixed
 * modes. The gzip wrapper is then normalised to a fixed header. The
 * uncompressed tar is byte-identical everywhere; the compressed bytes depend on
 * the zlib build, so the release build must use the pinned Node.js version.
 */
function writeDeterministicArchive(files) {
  const directories = new Set(["package"]);
  for (const name of files.keys()) {
    const parts = name.split("/");
    for (let i = 2; i < parts.length; i += 1) directories.add(parts.slice(0, i).join("/"));
  }
  const entries = [
    ...[...directories].map(name => ({ name, directory: true, mode: 0o755, data: Buffer.alloc(0) })),
    ...[...files].map(([name, data]) => ({
      name, directory: false, data,
      mode: EXECUTABLE_TARBALL_ENTRIES.includes(name) ? 0o755 : 0o644,
    })),
  ].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const blocks = [];
  for (const entry of entries) {
    blocks.push(tarHeader(entry.name, { directory: entry.directory, mode: entry.mode, size: entry.data.length }));
    if (entry.data.length) {
      blocks.push(entry.data, Buffer.alloc((TAR_BLOCK - (entry.data.length % TAR_BLOCK)) % TAR_BLOCK));
    }
  }
  blocks.push(Buffer.alloc(2 * TAR_BLOCK));
  const body = Buffer.concat(blocks);
  const tar = Buffer.concat([body, Buffer.alloc((TAR_RECORD - (body.length % TAR_RECORD)) % TAR_RECORD)]);
  const gzip = zlib.gzipSync(tar, { level: 9 });
  // Bytes 4-7 (mtime) are already zero; byte 9 is the OS code, which zlib sets per platform.
  gzip[9] = 0x03;
  return gzip;
}

function buildWindowsArchives(genericArchive, zipDirectory, outputDirectory, version, { windowsStoreQualification, architectures } = {}) {
  if (windowsStoreQualification !== undefined && !Object.hasOwn(WINDOWS_STORE_QUALIFICATION_PROFILES, windowsStoreQualification)) {
    throw new Error("Unknown Windows Store qualification profile");
  }
  const selected = architectures === undefined ? Object.keys(RUNTIMES) : architectures;
  if (!Array.isArray(selected) || selected.length === 0 || new Set(selected).size !== selected.length ||
      !selected.every(architecture => Object.hasOwn(RUNTIMES, architecture))) {
    throw new Error("architectures must be a non-empty, unique list of known Windows architectures");
  }
  const outputs = [];
  for (const architecture of selected) {
    const pin = RUNTIMES[architecture];
    const zipName = `node-v${VERSION}-win-${pin.upstream}.zip`;
    const zipPath = path.resolve(zipDirectory, zipName);
    if (digest(fs.readFileSync(zipPath)) !== pin.zipSha256) throw new Error(`Node archive checksum mismatch: ${zipName}`);
    const prefix = `node-v${VERSION}-win-${pin.upstream}`;
    const executable = extractZipEntry(zipPath, `${prefix}/node.exe`);
    if (digest(executable) !== pin.sha256) throw new Error(`Node executable checksum mismatch: ${architecture}`);
    const license = extractZipEntry(zipPath, `${prefix}/LICENSE`);
    if (!license.length) throw new Error(`Node license missing: ${architecture}`);

    const files = readGenericArchive(fs.readFileSync(genericArchive));
    const profile = architecture === "amd64" ? windowsStoreQualification : undefined;
    // The directory-based helpers keep their own tests; they run on a scratch copy of the files they edit.
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-agent-pack-"));
    try {
      const edited = ["package/package.json", "package/scripts/install-agent.ps1"];
      if (profile) {
        edited.push("package/src/capabilities/qualified-capabilities.json", "package/src/capabilities/qualified-capabilities.generated.js");
      }
      for (const name of edited) {
        if (!files.has(name)) throw new Error(`Generic archive lacks ${name}`);
        const target = path.join(tmp, ...name.split("/"));
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, files.get(name));
      }
      const packageRoot = path.join(tmp, "package");
      markBundledPackage(packageRoot);
      markBundledInstaller(packageRoot);
      if (profile) compileWindowsStoreQualification(packageRoot, profile);
      for (const name of edited) files.set(name, fs.readFileSync(path.join(tmp, ...name.split("/"))));
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }

    files.set(`package/runtime/${architecture}/node.exe`, executable);
    files.set("package/runtime/LICENSE", license);
    files.set("package/runtime/manifest.json", Buffer.from(JSON.stringify({ version: VERSION, architecture, path: `runtime/${architecture}/node.exe`, sha256: pin.sha256 }, null, 2) + "\n"));
    // The existing protected AD CS/IIS pilot expects its legacy archive name.
    const suffix = profile && profile !== "adcs-iis" ? `-qualification-${profile}` : "";
    const filename = `tokentimer-agent-${version}-windows-${architecture}${suffix}.tgz`;
    const archive = path.join(outputDirectory, filename);
    const bytes = writeDeterministicArchive(files);
    fs.writeFileSync(archive, bytes);
    const hash = digest(bytes);
    fs.writeFileSync(`${archive}.sha256`, `${hash}  ${filename}\n`);
    outputs.push({ archive, sha256: hash, architecture });
  }
  return outputs;
}

module.exports = {
  VERSION, RUNTIMES, WINDOWS_STORE_QUALIFICATION_PROFILES, EXECUTABLE_TARBALL_ENTRIES, digest,
  markBundledPackage, markBundledInstaller, compileWindowsStoreQualification, buildWindowsArchives,
  readGenericArchive, writeDeterministicArchive,
};
