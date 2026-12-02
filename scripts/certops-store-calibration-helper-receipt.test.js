"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const repository = path.resolve(__dirname, "..");
const windows = process.platform === "win32" && process.arch === "x64";
const sourceCommit = "a".repeat(40);

function fixture(t) {
  const parent = fs.realpathSync.native(os.tmpdir());
  const directory = fs.mkdtempSync(path.join(parent, "tt-helper-receipt-fixture-"));
  t.after(() => {
    assert.equal(path.dirname(fs.realpathSync.native(directory)).toLowerCase(), parent.toLowerCase());
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  });
  const original = Buffer.alloc(513);
  original.writeUInt16LE(0x5a4d, 0);
  original.writeUInt32LE(64, 60);
  original.writeUInt32LE(0x4550, 64);
  original.writeUInt16LE(0x8664, 68);
  original.writeUInt16LE(1, 70);
  original.writeUInt16LE(240, 84);
  original.writeUInt16LE(2, 86);
  original.writeUInt16LE(0x20b, 88);
  const projected = Buffer.alloc(528);
  original.copy(projected);
  projected.writeUInt32LE(123, 152);
  projected.writeUInt32LE(520, 232);
  projected.writeUInt32LE(8, 236);
  projected.writeUInt32LE(8, 520); // Structural fixture, contains no valid certificate.

  const programs = {};
  for (const [kind, bytes] of Object.entries({ original, projected })) {
    const subdir = path.join(directory, kind);
    fs.mkdirSync(subdir);
    programs[kind] = path.join(subdir, "store-scm-controller.exe");
    fs.writeFileSync(programs[kind], bytes);
  }
  return { directory, original, projected, programs };
}

function powershell(args, env = {}) {
  const result = spawnSync("pwsh.exe", ["-NoProfile", "-NonInteractive", ...args], {
    cwd: repository, env: { ...process.env, ...env }, encoding: "utf8", windowsHide: true, timeout: 20000,
  });
  assert.ifError(result.error);
  return result;
}

test("shared PE projection accepts Authenticode directory edits and rejects code or alignment changes", { skip: !windows }, t => {
  const { programs } = fixture(t);
  const result = powershell(["-Command", [
    "$ErrorActionPreference = 'Stop'",
    ". ./scripts/windows-authenticode-pe-image.ps1",
    "$original = [IO.File]::ReadAllBytes($env:TT_HELPER_PE_ORIGINAL)",
    "$projected = [IO.File]::ReadAllBytes($env:TT_HELPER_PE_PROJECTED)",
    "$sha = (Get-FileHash -LiteralPath $env:TT_HELPER_PE_ORIGINAL).Hash.ToLowerInvariant()",
    "Confirm-WindowsAuthenticodeImage $original $projected $sha",
    "foreach($offset in @(350,514)) {",
    "  $changed = $projected.Clone(); $changed[$offset] = 1",
    "  $accepted = $true; try { Confirm-WindowsAuthenticodeImage $original $changed $sha } catch { $accepted = $false }",
    "  if($accepted) { throw 'Accepted modified PE' }",
    "}",
  ].join("\n")], { TT_HELPER_PE_ORIGINAL: programs.original, TT_HELPER_PE_PROJECTED: programs.projected });
  assert.equal(result.status, 0, result.stderr);
});

test("Store helper receipt refuses mismatched build evidence and a structurally valid unsigned PE", { skip: !windows }, t => {
  const { directory, original, projected, programs } = fixture(t);
  const recordPath = path.join(directory, "unsigned-helper-build.json");
  const record = {
    schema: "certops-adcs-store-calibration-helper-unsigned-build-v1",
    role: "scmController",
    sourceCommit,
    platform: "windows/amd64",
    sourceArchiveSha256: "b".repeat(64),
    executable: "store-scm-controller.exe",
    unsignedPeSha256: sha256(original),
    producer: { toolchain: "fixture-only" },
  };
  const cases = [
    { change: { role: "processWitness" }, error: /differs from the reviewed helper role or source/ },
    { change: { sourceCommit: "c".repeat(40) }, error: /differs from the reviewed helper role or source/ },
    { change: { extra: true }, error: /exact unsigned build record shape/ },
    { change: {}, receiptPin: "d".repeat(64), error: /digest or length differs/ },
    { change: {}, error: /Embedded Authenticode signature is invalid/ },
  ];
  for (const { change, receiptPin, error } of cases) {
    const receipt = Buffer.from(JSON.stringify({ ...record, ...change }));
    fs.writeFileSync(recordPath, receipt);
    const result = powershell([
      "-File", "scripts/seal-store-calibration-helper-receipt.ps1",
      "-Role", "scmController", "-SourceCommit", sourceCommit,
      "-UnsignedBuildRecord", recordPath, "-UnsignedBuildRecordSha256", receiptPin || sha256(receipt),
      "-UnsignedProgram", programs.original, "-SignedProgram", programs.projected,
      "-SignedProgramSha256", sha256(projected),
      "-PublisherLeafSha256", "e".repeat(64), "-PublisherIssuerSha256", "f".repeat(64),
      "-PublisherProfileEku", "1.3.6.1.4.1.311.97.99.5.9",
    ]);
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, error);
  }
});
