"use strict";

/**
 * Build a release tarball for @tokentimer/agent and write a SHA-256 checksum
 * sidecar. Distribution is tarball + install-agent.sh (package stays private;
 * see README.md). The protected Windows agent release workflow signs and
 * verifies the Windows files before the archive is eligible for publication.
 *
 * See --help for optional Windows qualification profiles.
 */

const fs = require("node:fs");
const assert = require("node:assert/strict");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const { spawnSync } = require("node:child_process");
const { main: buildWindowsServiceHost } = require("./build-windows-service-host.js");
const { main: buildWindowsChainHelper } = require("./build-windows-chain-helper.js");
const {
  main: buildObservedRevocationHelper,
  buildOne: buildObservedRevocationTarget,
  targets: observedRevocationTargets,
} = require("./build-observed-revocation-helper.js");
const { buildOne: buildWindowsHelper, TARGET_ARCHES } = require("./build-windows-chain-helper.js");
const {
  buildWindowsArchives,
  EXECUTABLE_TARBALL_ENTRIES,
  WINDOWS_STORE_QUALIFICATION_PROFILES,
} = require("./windows-runtime-package.js");

const packageRoot = path.resolve(__dirname, "..");
const pkg = JSON.parse(
  fs.readFileSync(path.join(packageRoot, "package.json"), "utf8"),
);

/** Any of these appearing anywhere in the shipped tarball is a release
 * blocker: a production artifact must never contain private-key material,
 * even test-only fixtures. Checked both by filename and by content marker
 * (in case a key is embedded in a non "*.key.pem" file). */
const FORBIDDEN_FILENAME_PATTERN = /\.key(\.pem)?$/i;
// Requires a full PEM block (BEGIN...base64/whitespace...END), not just the
// marker substring, so this module's own detection logic and legitimate
// test/redaction code that merely *mentions* the marker do not self-match.
const PRIVATE_KEY_PEM_BLOCK_PATTERN =
  /-----BEGIN (?:RSA |EC |ENCRYPTED |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |ENCRYPTED |DSA )?PRIVATE KEY-----/;

/**
 * Extracts the tarball to a temp dir and scans every entry for private-key
 * material. Throws with the offending path(s) if any are found.
 * @param {string} tarballPath
 */
// Only fixed categories and process metadata can enter qualification reports.
function tarInspectionDiagnostic(result) {
  const stderr = String(result?.stderr || "").toLowerCase();
  let category = "other";
  if (/permission denied|access is denied/.test(stderr)) category = "permission-denied";
  else if (/file name too long|filename too long|path too long/.test(stderr)) category = "path-too-long";
  else if (/unrecognized archive|invalid archive|truncated|unexpected end of file|unexpected eof/.test(stderr)) category = "invalid-archive";
  else if (/cannot create|can't create|failed to create/.test(stderr)) category = "create-failed";
  else if (/cannot open|can't open|no such file/.test(stderr)) category = "open-failed";
  const allowedSpawnCodes = ["ENOENT", "EACCES", "EPERM", "ENOBUFS", "ETIMEDOUT"];
  return {
    exitStatus: Number.isInteger(result?.status) && result.status >= -2147483648 && result.status <= 2147483647 ? result.status : null,
    spawnCode: allowedSpawnCodes.includes(result?.error?.code) ? result.error.code : null,
    category,
  };
}

function assertNoPrivateKeyMaterial(tarballPath) {
  const scanDir = fs.mkdtempSync(path.join(os.tmpdir(), "tokentimer-agent-pack-scan-"));
  try {
    // GNU tar interprets a Windows drive colon in an absolute archive path as
    // a remote host. Scan an owned copy using a relative name from the same
    // temporary volume; this also works when the output is on another drive.
    const extractDir = path.join(scanDir, "contents");
    fs.mkdirSync(extractDir);
    fs.copyFileSync(tarballPath, path.join(scanDir, "archive.tgz"));
    const extract = spawnSync("tar", ["-xzf", "../archive.tgz"], {
      cwd: extractDir,
      encoding: "utf8",
    });
    if (extract.status !== 0) {
      const error = new Error(
        `pack-release: could not inspect tarball contents for private-key material ` +
          `(tar exited ${extract.status}): ${extract.stderr || extract.stdout || ""}`,
      );
      error.code = "CERTOPS_TAR_INSPECTION_FAILED";
      error.qualificationTarInspection = tarInspectionDiagnostic(extract);
      throw error;
    }

    const offenders = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const entryPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(entryPath);
          continue;
        }
        if (!entry.isFile()) continue;

        const relative = path.relative(extractDir, entryPath);
        if (FORBIDDEN_FILENAME_PATTERN.test(entry.name)) {
          offenders.push(`${relative} (forbidden filename pattern)`);
          continue;
        }

        // Best-effort content scan: only meaningful for text files, but a
        // private key embedded in a binary file would fail to load anyway.
        let content;
        try {
          content = fs.readFileSync(entryPath, "utf8");
        } catch {
          continue;
        }
        if (PRIVATE_KEY_PEM_BLOCK_PATTERN.test(content)) {
          offenders.push(`${relative} (contains a private-key PEM block)`);
        }
      }
    };
    walk(extractDir);

    if (offenders.length > 0) {
      throw new Error(
        "pack-release: refusing to ship a tarball containing private-key material:\n" +
          offenders.map((line) => `  - ${line}`).join("\n"),
      );
    }
  } finally {
    fs.rmSync(scanDir, { recursive: true, force: true });
  }
}

// Windows cannot represent Unix execute bits on source files. Normalize the
// three known archive entries before computing the checksum so a release
// packed on Windows remains runnable on Linux. Reject malformed/missing entries.
function setArchiveExecutableEntries(tarballPath) {
  const tar = zlib.gunzipSync(fs.readFileSync(tarballPath));
  const remaining = new Set(EXECUTABLE_TARBALL_ENTRIES);
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const field = (start, length) => header.subarray(start, start + length).toString("utf8").replace(/\0.*$/, "");
    const name = field(0, 100);
    const prefix = field(345, 155);
    const entry = prefix ? `${prefix}/${name}` : name;
    const rawSize = field(124, 12).trim();
    if (!/^[0-7]+$/.test(rawSize)) throw new Error("pack-release: invalid tar entry size");
    const size = Number.parseInt(rawSize, 8);
    if (!Number.isSafeInteger(size) || offset + 512 + size > tar.length) throw new Error("pack-release: truncated tar entry");
    if (remaining.has(entry)) {
      if (header[156] !== 0 && header[156] !== 48) throw new Error(`pack-release: executable is not a regular file: ${entry}`);
      header.write("0000755\0", 100, 8, "ascii");
      header.fill(32, 148, 156);
      const checksum = header.reduce((sum, byte) => sum + byte, 0).toString(8).padStart(6, "0");
      header.write(`${checksum}\0 `, 148, 8, "ascii");
      remaining.delete(entry);
    }
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  if (remaining.size) throw new Error(`pack-release: executable archive entries missing: ${[...remaining].join(", ")}`);
  fs.writeFileSync(tarballPath, zlib.gzipSync(tar, { level: 9, mtime: 0 }));
}

/**
 * Fails when an operator-run script lost its executable bit. npm pack keeps
 * the on-disk mode, so this catches a git mode of 100644. Windows checkouts
 * carry no mode bits, so the check only means something off win32 (release
 * packs on Linux).
 * @param {string} tarballPath
 * @param {{ platform?: string }} [options]
 */
function assertExecutableEntries(tarballPath, { platform = process.platform } = {}) {
  if (platform === "win32") return;
  const archive = path.resolve(tarballPath);
  const list = spawnSync("tar", ["-tvzf", path.basename(archive)], {
    cwd: path.dirname(archive), encoding: "utf8",
  });
  if (list.status !== 0) {
    throw new Error(
      `pack-release: could not list tarball modes (tar exited ${list.status}): ${list.stderr || ""}`,
    );
  }
  const lines = list.stdout.split(/\r?\n/);
  const missing = [];
  for (const entry of EXECUTABLE_TARBALL_ENTRIES) {
    const line = lines.find((candidate) => candidate.endsWith(` ${entry}`));
    // Owner execute bit is the 4th character of the mode string.
    if (!line || line[3] !== "x") missing.push(entry);
  }
  if (missing.length > 0) {
    throw new Error(
      "pack-release: operator-run scripts must be executable in the tarball " +
        "(git mode 100755):\n" +
        missing.map((entry) => `  - ${entry}`).join("\n"),
    );
  }
}

function parseArgs(argv) {
  let outDir = path.join(packageRoot, "dist");
  let windowsRuntimeDir;
  let windowsStoreQualification;
  let windowsArchitecture;
  let linuxOnly = false;
  const qualificationProfiles = Object.keys(WINDOWS_STORE_QUALIFICATION_PROFILES).join(", ");
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--out-dir") {
      if (!argv[i + 1] || argv[i + 1].startsWith("--")) {
        throw new Error("--out-dir requires a directory");
      }
      outDir = path.resolve(argv[++i]);
    } else if (arg.startsWith("--out-dir=")) {
      outDir = path.resolve(arg.slice("--out-dir=".length));
    } else if (arg === "--windows-runtime-dir") {
      if (!argv[i + 1] || argv[i + 1].startsWith("--")) {
        throw new Error("--windows-runtime-dir requires a directory");
      }
      windowsRuntimeDir = path.resolve(argv[++i]);
    } else if (arg.startsWith("--windows-runtime-dir=")) {
      const value = arg.slice("--windows-runtime-dir=".length);
      if (!value) throw new Error("--windows-runtime-dir requires a directory");
      windowsRuntimeDir = path.resolve(value);
    } else if (arg === "--windows-store-iis-qualification" || arg === "--windows-store-qualification") {
      if (windowsStoreQualification !== undefined) throw new Error("Select one Windows Store qualification profile");
      const profile = arg === "--windows-store-iis-qualification" ? "adcs-iis" : argv[++i];
      if (!Object.hasOwn(WINDOWS_STORE_QUALIFICATION_PROFILES, profile)) {
        throw new Error(`--windows-store-qualification requires ${qualificationProfiles}`);
      }
      windowsStoreQualification = profile;
    } else if (arg === "--windows-architecture") {
      if (!argv[i + 1] || argv[i + 1].startsWith("--")) {
        throw new Error("--windows-architecture requires amd64");
      }
      windowsArchitecture = argv[++i];
    } else if (arg.startsWith("--windows-architecture=")) {
      windowsArchitecture = arg.slice("--windows-architecture=".length);
    } else if (arg === "--linux-only") {
      linuxOnly = true;
    } else if (arg === "-h" || arg === "--help") {
      process.stdout.write("Usage: node scripts/pack-release.js [--out-dir DIR] " +
        "[--windows-runtime-dir DIR [--windows-architecture amd64] [--windows-store-qualification PROFILE] | --linux-only]\n" +
        `Windows Store qualification profiles (AMD64 only): ${qualificationProfiles}\n`);
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (linuxOnly && windowsRuntimeDir) {
    throw new Error("--linux-only and --windows-runtime-dir cannot be combined");
  }
  if (windowsStoreQualification && !windowsRuntimeDir) {
    throw new Error("Windows Store qualification requires --windows-runtime-dir");
  }
  if (windowsArchitecture !== undefined) {
    if (windowsArchitecture !== "amd64") throw new Error("--windows-architecture supports only amd64");
    if (!windowsRuntimeDir) throw new Error("--windows-architecture requires --windows-runtime-dir");
    if (linuxOnly) throw new Error("--linux-only and --windows-architecture cannot be combined");
  }
  return { outDir, windowsRuntimeDir, windowsStoreQualification, windowsArchitecture, linuxOnly };
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function main(argv = process.argv.slice(2)) {
  if (pkg.private !== true) {
    throw new Error(
      "refusing to pack: @tokentimer/agent is expected to remain private; " +
        "distribution is via tarball + install-agent.sh (see README.md)",
    );
  }

  const { outDir, windowsRuntimeDir, windowsStoreQualification, windowsArchitecture, linuxOnly } = parseArgs(argv);
  if (linuxOnly) {
    assert.equal(process.platform, "linux");
    assert.deepEqual(pkg.os, ["linux"]);
    assert.ok(pkg.files.every(file => !/\.exe$|install-agent\.ps1$/i.test(file)));
  }
  fs.mkdirSync(outDir, { recursive: true });

  // The Windows service host binaries ship inside bin/ (see package.json's
  // "files"), so they must exist before npm pack runs; build them fresh
  // here rather than trusting a stale bin/*.exe left over from a previous
  // run to still match the current windows-service-host/ source.
  // Pass [] so build-windows-service-host does not inherit pack-release's
  // process.argv --out-dir (agent-dist/), which would write the host exes
  // next to the tarball instead of packages/agent/bin/ and leave the
  // packed tarball without the Windows service host.
  const binDir = path.join(packageRoot, "bin");
  if (linuxOnly) {
    for (const target of observedRevocationTargets.filter(({ os }) => os === "linux")) {
      buildObservedRevocationTarget(target, binDir);
    }
  } else {
    buildWindowsServiceHost([]);
    // Rebuild the chain/store-survivor helper for each shipped architecture too.
    // Source-tree reference/dist executables are never distribution inputs.
    buildWindowsChainHelper([]);
    buildObservedRevocationHelper([]);
    for (const arch of TARGET_ARCHES) buildWindowsHelper(arch, binDir, {
      sourceDir: path.join(packageRoot, "reference/adcs-cmc"),
      outputName: `tokentimer-adcs-cmc-${arch}.exe`,
    });
  }

  const packEnv = Object.fromEntries(
    Object.entries(process.env).filter(
      ([key]) => key.toLowerCase() !== "npm_config_pack_destination",
    ),
  );
  // Keep the destination out of the Windows command shell arguments.
  packEnv.npm_config_pack_destination = outDir;
  const pack = spawnSync("npm", ["pack"], {
    cwd: packageRoot,
    encoding: "utf8",
    shell: process.platform === "win32",
    env: packEnv,
  });
  if (pack.status !== 0) {
    throw new Error(
      `npm pack failed:\n${pack.stdout || ""}\n${pack.stderr || ""}`,
    );
  }

  let tarballName = pack.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .pop();
  if (!tarballName || !tarballName.endsWith(".tgz")) {
    throw new Error(`npm pack did not report a tarball name: ${pack.stdout}`);
  }
  if (linuxOnly) {
    const linuxName = `tokentimer-agent-linux-${pkg.version}.tgz`;
    fs.renameSync(path.join(outDir, tarballName), path.join(outDir, linuxName));
    tarballName = linuxName;
  }

  const tarballPath = path.join(outDir, tarballName);
  if (!fs.existsSync(tarballPath)) {
    throw new Error(`packed tarball missing: ${tarballPath}`);
  }

  setArchiveExecutableEntries(tarballPath);
  assertNoPrivateKeyMaterial(tarballPath);
  assertExecutableEntries(tarballPath);

  const digest = sha256File(tarballPath);
  const checksumName = `${tarballName}.sha256`;
  const checksumPath = path.join(outDir, checksumName);
  // Coreutils `sha256sum -c` friendly format: "<hash>  <filename>"
  fs.writeFileSync(checksumPath, `${digest}  ${tarballName}\n`, "utf8");

  // Default callers keep building both architectures; amd64-only packs never need the arm64 Node ZIP.
  const windowsArchives = windowsRuntimeDir
    ? buildWindowsArchives(tarballPath, windowsRuntimeDir, outDir, pkg.version, {
      windowsStoreQualification,
      ...(windowsArchitecture ? { architectures: [windowsArchitecture] } : {}),
    })
    : [];
  for (const artifact of windowsArchives) {
    assertNoPrivateKeyMaterial(artifact.archive);
    assertExecutableEntries(artifact.archive);
  }

  process.stdout.write(
    [
      `Packed ${tarballName}`,
      `Version ${pkg.version}`,
      `SHA256 ${digest}`,
      `Checksum file ${checksumName}`,
      ...windowsArchives.map((artifact) => `Windows ${artifact.architecture}: ${path.basename(artifact.archive)} SHA256 ${artifact.sha256}`),
      "Signing: unsigned build output.",
      "",
    ].join("\n"),
  );

  return { tarballPath, checksumPath, digest, version: pkg.version, windowsArchives };
}

module.exports = {
  main,
  parseArgs,
  sha256File,
  assertNoPrivateKeyMaterial,
  assertExecutableEntries,
  setArchiveExecutableEntries,
  tarInspectionDiagnostic,
};

if (require.main === module) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`pack-release: ${error.message}\n`);
    process.exitCode = 1;
  }
}
