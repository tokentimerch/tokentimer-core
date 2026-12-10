"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { holdStoreCalibrationPrograms, verifyStoreCalibrationHelperBuildReceipt } =
  require("../infra/certops-adcs/store-calibration-program-custody.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const schema = "certops-adcs-store-calibration-helper-build-v1";
const sourceCommit = "a".repeat(40);
const platform = "windows/amd64";
const buildChainId = "sha256:" + "b".repeat(64);
const helperRoles = ["processWitness", "scmController"];

function receiptBytes(role, peSha256, fields = {}) {
  return Buffer.from(JSON.stringify({ schema, role, sourceCommit, platform, peSha256, buildChainId, ...fields }));
}

test("helper receipt requires exact original bytes, role, source, PE, architecture and build chain", () => {
  const pe = "c".repeat(64);
  const raw = receiptBytes("scmController", pe);
  const program = { sourceCommit, binarySha256: pe, buildReceiptSha256: hash(raw) };
  verifyStoreCalibrationHelperBuildReceipt(raw, "scmController", program);
  assert.throws(() => verifyStoreCalibrationHelperBuildReceipt(raw, "processWitness", program));
  assert.throws(() => verifyStoreCalibrationHelperBuildReceipt(raw, "collector", program));
  assert.throws(() => verifyStoreCalibrationHelperBuildReceipt(Buffer.concat([raw, Buffer.from("\n")]), "scmController", program));
  for (const fields of [{ schema: "different" }, { sourceCommit: "d".repeat(40) }, { peSha256: "e".repeat(64) },
    { platform: "windows/arm64" }, { buildChainId: "unbound" }, { extra: true }]) {
    const changed = receiptBytes("scmController", pe, fields);
    assert.throws(() => verifyStoreCalibrationHelperBuildReceipt(changed, "scmController",
      { ...program, buildReceiptSha256: hash(changed) }));
  }
  const duplicate = Buffer.from(raw.toString().replace('"role":', '"role":"processWitness","role":'));
  assert.throws(() => verifyStoreCalibrationHelperBuildReceipt(duplicate, "scmController",
    { ...program, buildReceiptSha256: hash(duplicate) }));
  const oversized = Buffer.alloc(4097, 0x20);
  assert.throws(() => verifyStoreCalibrationHelperBuildReceipt(oversized, "scmController",
    { ...program, buildReceiptSha256: hash(oversized) }));
});

function stagedFixture(context) {
  const base = fs.realpathSync.native(os.tmpdir());
  const root = fs.mkdtempSync(path.join(base, "tt-store-program-custody-"));
  assert.equal(path.dirname(fs.realpathSync.native(root)).toLowerCase(), base.toLowerCase());
  context.after(() => {
    assert.equal(path.dirname(fs.realpathSync.native(root)).toLowerCase(), base.toLowerCase());
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  });
  const stage = path.join(root, "stage");
  fs.mkdirSync(stage);
  const programPaths = {};
  for (const [role, name] of Object.entries({ collector: "whoami.exe", processWitness: "where.exe", scmController: "hostname.exe" })) {
    const source = path.join(process.env.SystemRoot, "System32", name);
    programPaths[role] = path.join(stage, name);
    fs.copyFileSync(source, programPaths[role], fs.constants.COPYFILE_EXCL);
  }

  const signerRead = spawnSync("pwsh.exe", ["-NoProfile", "-NonInteractive", "-Command", [
    "$ErrorActionPreference = 'Stop'",
    "$paths = ConvertFrom-Json -AsHashtable $env:TT_STORE_PROGRAM_CUSTODY_FIXTURE",
    "$leaves = @{}",
    "foreach ($role in $paths.Keys) { " +
      "$sig = Get-AuthenticodeSignature -LiteralPath $paths[$role];" +
      "if ($sig.Status -ne 'Valid' -or $null -eq $sig.TimeStamperCertificate) { throw 'Signed Windows executable fixture required' };" +
      "$leaves[$role] = $sig.SignerCertificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() }",
    "ConvertTo-Json -Compress -InputObject $leaves",
  ].join("\n")], {
    windowsHide: true, encoding: "utf8", timeout: 30_000,
    env: { ...process.env, TT_STORE_PROGRAM_CUSTODY_FIXTURE: JSON.stringify(programPaths) },
  });
  assert.ifError(signerRead.error);
  assert.equal(signerRead.status, 0, signerRead.stderr);
  const leaves = JSON.parse(signerRead.stdout);
  const programs = {};
  const helperBuildReceiptPaths = {};
  for (const [role, file] of Object.entries(programPaths)) {
    const binarySha256 = hash(fs.readFileSync(file));
    programs[role] = { sourceCommit, binarySha256, publisherLeafSha256: leaves[role] };
    if (helperRoles.includes(role)) {
      const raw = receiptBytes(role, binarySha256);
      const filename = path.join(stage, role + ".json");
      fs.writeFileSync(filename, raw, { flag: "wx" });
      helperBuildReceiptPaths[role] = filename;
      programs[role].buildReceiptSha256 = hash(raw);
    }
  }
  return { root, stage, programs, programPaths, helperBuildReceiptPaths };
}

test("Windows custody holds three signed files and ancestors through benign process creation", {
  skip: process.platform !== "win32" || process.arch !== "x64",
  timeout: 100_000,
}, async context => {
  const setup = stagedFixture(context);
  const { root, stage, programPaths, helperBuildReceiptPaths, programs } = setup;
  const lease = new AbortController();
  const held = await holdStoreCalibrationPrograms({ ...setup, signal: lease.signal });
  const names = [...Object.values(programPaths), ...Object.values(helperBuildReceiptPaths)];
  const renamed = path.join(root, "stage-renamed");
  const refused = { code: /^(?:EACCES|EPERM|EBUSY)$/ };
  try {
    held.assertHeld();
    assert.deepEqual(held.programPaths, programPaths);
    for (const [role, file] of Object.entries(programPaths)) {
      assert.equal(hash(fs.readFileSync(file)), programs[role].binarySha256);
    }
    for (const name of names) {
      assert.throws(() => fs.closeSync(fs.openSync(name, "r+")), refused);
      assert.throws(() => fs.renameSync(name, name + ".renamed"), refused);
    }
    assert.throws(() => fs.renameSync(stage, renamed), refused);
    const child = spawnSync(held.programPaths.scmController, [], { windowsHide: true, timeout: 10_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 0);
    assert.ok(child.stdout.length > 0);
    lease.abort();
    assert.throws(() => fs.renameSync(stage, renamed), refused);
  } finally {
    await held[Symbol.asyncDispose]();
  }
  fs.renameSync(stage, renamed);
  assert.throws(() => held.assertHeld());
});

test("Windows custody refuses a reparse path and releases partial opens", {
  skip: process.platform !== "win32" || process.arch !== "x64",
  timeout: 100_000,
}, async context => {
  const { root, stage, programs, programPaths, helperBuildReceiptPaths } = stagedFixture(context);
  const alias = path.join(root, "alias");
  fs.symlinkSync(stage, alias, "junction");
  try {
    const throughJunction = path.join(alias, path.basename(programPaths.processWitness));
    await assert.rejects(holdStoreCalibrationPrograms({ programs, programPaths: { ...programPaths, processWitness: throughJunction },
      helperBuildReceiptPaths, signal: AbortSignal.timeout(60_000) }), /custody was lost or refused/);
  } finally {
    fs.unlinkSync(alias);
  }
  fs.renameSync(stage, path.join(root, "stage-released"));
});
