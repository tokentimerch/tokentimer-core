"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { describe, it, beforeEach, afterEach } = require("node:test");

const platform = require("./index.js");
const durability = require("./durability.js");
const { spawnInConstrainedLanguage } = require("../../scripts/constrained-language-spawn.js");

const IS_WIN32 = process.platform === "win32";
const OWN_SID = "S-1-5-21-1-2-3-1001";

/**
 * Builds a spawn stub. Each entry maps an executable name to a handler that
 * receives the arguments and returns { status, stdout, stderr } or an error.
 * `powershell` defaults to reporting OWN_SID as the owner, since almost every
 * test exercises a path the agent itself created and therefore legitimately
 * owns; tests that care about a different owner override it explicitly.
 */
function fakeSpawn(handlers) {
  const calls = [];
  const merged = { powershell: () => ({ stdout: `${OWN_SID}\r\n` }), ...handlers };
  const spawn = (file, args) => {
    calls.push({ file, args });
    // Production resolves System32 absolute paths; match on basename so stubs
    // stay keyed as "whoami" / "icacls" / "powershell".
    const base = path.parse(file).name.toLowerCase();
    const handler = merged[base] || merged[file];
    if (!handler) return { error: Object.assign(new Error("nope"), { code: "ENOENT" }) };
    return { status: 0, stdout: "", stderr: "", ...handler(args) };
  };
  spawn.calls = calls;
  return spawn;
}

function whoamiHandler() {
  return { stdout: `"host\\agent","${OWN_SID}"\r\n` };
}

/** Writes an icacls /save-shaped UTF-16LE file for the /save target path. */
function icaclsSaveHandler(sddl) {
  return (args) => {
    const saveIndex = args.indexOf("/save");
    if (saveIndex !== -1) {
      fs.writeFileSync(args[saveIndex + 1], Buffer.from(`name\r\n${sddl}\r\n`, "utf16le"));
    }
    return { status: 0 };
  };
}

describe("platform: SDDL parsing", () => {
  it("reads the protected flag, aliases and inherited entries", () => {
    const parsed = platform.parseDaclSddl(
      `D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)(A;ID;0x1200a9;;;BU)`,
    );
    assert.equal(parsed.protectedDacl, true);
    assert.deepEqual(
      parsed.aces.map((ace) => ace.sid),
      [OWN_SID, platform.SYSTEM_SID, "S-1-5-32-545"],
    );
    assert.deepEqual(
      parsed.aces.map((ace) => ace.inherited),
      [false, false, true],
    );
  });

  it("does not report a protected DACL for an inheriting one", () => {
    const parsed = platform.parseDaclSddl(`D:AI(A;ID;FA;;;${OWN_SID})`);
    assert.equal(parsed.protectedDacl, false);
    assert.equal(parsed.aces.length, 1);
  });

  it("refuses SDDL without a DACL", () => {
    assert.throws(() => platform.parseDaclSddl("O:BAG:BA"), /SDDL has no DACL/);
  });
});

describe("platform: permission application", () => {
  beforeEach(() => platform.resetPlatformCaches());
  afterEach(() => platform.resetPlatformCaches());

  it("chmods on POSIX and never shells out", () => {
    const chmodCalls = [];
    const spawn = fakeSpawn({});
    const result = platform.applyRestrictivePermissions("/state/credential", {
      platform: "linux",
      spawn,
      fsImpl: { chmodSync: (p, mode) => chmodCalls.push([p, mode]) },
    });
    assert.deepEqual(result, { mechanism: "posix-mode", mode: 0o600 });
    assert.deepEqual(chmodCalls, [["/state/credential", 0o600]]);
    assert.equal(spawn.calls.length, 0);
  });

  it("uses 0700 for directories on POSIX", () => {
    const chmodCalls = [];
    platform.applyRestrictivePermissions("/state", {
      kind: "directory",
      platform: "linux",
      fsImpl: { chmodSync: (p, mode) => chmodCalls.push([p, mode]) },
    });
    assert.deepEqual(chmodCalls, [["/state", 0o700]]);
  });

  it("removes inheritance and grants only SYSTEM plus its own identity on win32", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`),
    });
    const result = platform.applyRestrictivePermissions("C:\\state\\credential", {
      platform: "win32",
      spawn,
      tmpDir: os.tmpdir(),
    });
    assert.equal(result.mechanism, "windows-acl");
    assert.equal(result.inheritance, "removed");
    assert.deepEqual(result.removed, []);
    const icacls = spawn.calls.find(
      (call) => path.parse(call.file).name.toLowerCase() === "icacls",
    );
    assert.deepEqual(icacls.args, [
      "C:\\state\\credential",
      "/inheritance:r",
      "/grant:r",
      `*${platform.SYSTEM_SID}:(F)`,
      `*${OWN_SID}:(F)`,
    ]);
  });

  it("removes a foreign ACE that survived /grant:r, then re-verifies", () => {
    // icacls /grant:r only replaces the entries of the principals it names, so
    // a pre-existing explicit Everyone ACE survives it.
    const sddls = [
      `D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)(A;;FA;;;WD)`,
      `D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`,
    ];
    let read = 0;
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: (args) => {
        const saveIndex = args.indexOf("/save");
        if (saveIndex !== -1) {
          fs.writeFileSync(
            args[saveIndex + 1],
            Buffer.from(`name\r\n${sddls[Math.min(read++, sddls.length - 1)]}\r\n`, "utf16le"),
          );
        }
        return { status: 0 };
      },
    });
    const result = platform.applyRestrictivePermissions("C:\\state\\credential", {
      platform: "win32",
      spawn,
      tmpDir: os.tmpdir(),
    });
    assert.deepEqual(result.removed, ["S-1-1-0"]);
    const removeCall = spawn.calls.find((call) => call.args.includes("/remove:g"));
    assert.deepEqual(removeCall.args, [
      "C:\\state\\credential",
      "/remove:g",
      "*S-1-1-0",
      "/remove:d",
      "*S-1-1-0",
    ]);
  });

  it("fails when a foreign ACE is still present after enforcement", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)(A;;FA;;;WD)`),
    });
    assert.throws(
      () =>
        platform.applyRestrictivePermissions("C:\\state\\credential", {
          platform: "win32",
          spawn,
          tmpDir: os.tmpdir(),
        }),
      /still grants S-1-1-0 after enforcement/,
    );
  });

  it("grants inheritable rights on a directory so new files start restricted", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;OICI;FA;;;${OWN_SID})(A;OICI;FA;;;SY)`),
    });
    platform.applyRestrictivePermissions("C:\\state", {
      kind: "directory",
      platform: "win32",
      spawn,
      tmpDir: os.tmpdir(),
    });
    const icacls = spawn.calls.find(
      (call) => path.parse(call.file).name.toLowerCase() === "icacls",
    );
    assert.ok(icacls.args.includes(`*${platform.SYSTEM_SID}:(OI)(CI)(F)`));
    assert.ok(icacls.args.includes(`*${OWN_SID}:(OI)(CI)(F)`));
  });

  it("lets administrators traverse state without inheritable or write rights", () => {
    const spawn = fakeSpawn({
      whoami: () => ({ stdout: `"nt authority\\system","${platform.SYSTEM_SID}"\r\n` }),
      icacls: icaclsSaveHandler("D:PAI(A;OICI;FA;;;SY)(A;;0x1200a9;;;BA)"),
      powershell: () => ({ stdout: `${platform.SYSTEM_SID}\r\n` }),
    });
    platform.applyRestrictivePermissions("C:\\state", {
      kind: "directory", includeAdministrators: true, platform: "win32", spawn,
      tmpDir: os.tmpdir(),
    });
    const grant = spawn.calls.find((call) => call.args.includes("/grant:r"));
    assert.ok(grant.args.includes(`*${platform.ADMINISTRATORS_SID}:(RX)`));
    assert.ok(grant.args.includes(`*${platform.SYSTEM_SID}:(OI)(CI)(F)`));
  });

  it("grants administrators access to config without changing secret-file defaults", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)(A;;FA;;;BA)`),
    });
    platform.applyRestrictivePermissions("C:\\state\\config.json", {
      includeAdministrators: true, platform: "win32", spawn, tmpDir: os.tmpdir(),
    });
    const grant = spawn.calls.find((call) => call.args.includes("/grant:r"));
    assert.ok(grant.args.includes(`*${platform.ADMINISTRATORS_SID}:(F)`));
  });

  it("resolves whoami through System32 so Git Bash cannot shadow it", () => {
    const spawn = fakeSpawn({ whoami: whoamiHandler });
    const sid = platform.currentUserSid({ spawn, useCache: false });
    assert.equal(sid, OWN_SID);
    assert.equal(spawn.calls[0].file, platform.windowsSystem32Tool("whoami"));
  });

  it("uses Windows PowerShell from System32 for owner checks, independent of PATH", () => {
    const spawn = fakeSpawn({});
    assert.equal(platform.readWindowsOwnerSid("C:\\state\\config.json", { spawn }), OWN_SID);
    assert.equal(spawn.calls[0].file, path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"));
  });

  it("collapses the grant list when the agent already runs as SYSTEM", () => {
    const spawn = fakeSpawn({
      whoami: () => ({ stdout: `"nt authority\\system","${platform.SYSTEM_SID}"\r\n` }),
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;SY)`),
      powershell: () => ({ stdout: `${platform.SYSTEM_SID}\r\n` }),
    });
    const result = platform.applyRestrictivePermissions("C:\\state\\credential", {
      platform: "win32",
      spawn,
      tmpDir: os.tmpdir(),
    });
    assert.deepEqual(result.principals, [platform.SYSTEM_SID]);
  });

  it("fails instead of continuing when icacls is unavailable", () => {
    const spawn = fakeSpawn({ whoami: whoamiHandler });
    assert.throws(
      () =>
        platform.applyRestrictivePermissions("C:\\state\\credential", {
          platform: "win32",
          spawn,
        }),
      /icacls is not available on this host/,
    );
  });

  it("fails when icacls reports a non-zero exit", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: () => ({ status: 5, stderr: "Access is denied." }),
    });
    assert.throws(
      () =>
        platform.applyRestrictivePermissions("C:\\state\\credential", {
          platform: "win32",
          spawn,
        }),
      /icacls exited 5 .*remains unprotected/s,
    );
  });

  it("fails when the agent's own SID cannot be resolved", () => {
    const spawn = fakeSpawn({ whoami: () => ({ stdout: "no sid here" }) });
    assert.throws(
      () => platform.currentUserSid({ spawn, useCache: false }),
      /could not parse a SID/,
    );
  });

  it("fails closed when the resulting owner is not in the trusted allowlist", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`),
      powershell: () => ({ stdout: "S-1-5-21-9-9-9-9999\r\n" }),
    });
    assert.throws(
      () =>
        platform.applyRestrictivePermissions("C:\\state\\credential", {
          platform: "win32",
          spawn,
          tmpDir: os.tmpdir(),
        }),
      /owner is S-1-5-21-9-9-9-9999.*not one of the trusted owners/s,
    );
  });

  it("accepts SYSTEM or Administrators as a trusted owner", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`),
      powershell: () => ({ stdout: `${platform.ADMINISTRATORS_SID}\r\n` }),
    });
    const result = platform.applyRestrictivePermissions("C:\\state\\credential", {
      platform: "win32",
      spawn,
      tmpDir: os.tmpdir(),
    });
    assert.equal(result.mechanism, "windows-acl");
  });

  it("fails closed when powershell is unavailable to verify the owner", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`),
    });
    const bareSpawn = (file, args) => {
      if (path.parse(file).name.toLowerCase() === "powershell") return { error: Object.assign(new Error("nope"), { code: "ENOENT" }) };
      return spawn(file, args);
    };
    assert.throws(
      () =>
        platform.applyRestrictivePermissions("C:\\state\\credential", {
          platform: "win32",
          spawn: bareSpawn,
          tmpDir: os.tmpdir(),
        }),
      /powershell is not available on this host/,
    );
  });
});

describe("platform: permission verification", () => {
  let tmpDir;

  beforeEach(() => {
    platform.resetPlatformCaches();
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-platform-"));
  });

  afterEach(() => {
    platform.resetPlatformCaches();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function targetFile() {
    const filePath = path.join(tmpDir, "credential");
    fs.writeFileSync(filePath, "secret");
    return filePath;
  }

  it("accepts a DACL limited to the agent, SYSTEM and Administrators", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(
        `D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)(A;;FA;;;BA)`,
      ),
    });
    const result = platform.assertRestrictivePermissions(targetFile(), {
      label: "credential file",
      platform: "win32",
      spawn,
      tmpDir,
    });
    assert.equal(result.mechanism, "windows-acl");
  });

  it("refuses a DACL that grants any other principal", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;WD)`),
    });
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(targetFile(), {
          label: "credential file",
          platform: "win32",
          spawn,
          tmpDir,
        }),
      /grants access to S-1-1-0/,
    );
  });

  it("accepts an inheriting DACL whose inherited entries are all allowlisted", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:AI(A;ID;FA;;;${OWN_SID})(A;ID;FA;;;SY)`),
    });
    assert.equal(
      platform.assertRestrictivePermissions(targetFile(), {
        label: "credential file",
        platform: "win32",
        spawn,
        tmpDir,
      }).mechanism,
      "windows-acl",
    );
  });

  it("requires an explicitly protected DACL for state the agent creates itself", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:AI(A;ID;FA;;;${OWN_SID})(A;ID;FA;;;SY)`),
    });
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(targetFile(), {
          label: "agent state file",
          requireProtected: true,
          platform: "win32",
          spawn,
          tmpDir,
        }),
      /still inherits from its parent directory/,
    );
  });

  it("refuses an empty DACL rather than reading it as harmless", () => {
    const spawn = fakeSpawn({ whoami: whoamiHandler, icacls: icaclsSaveHandler("D:P") });
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(targetFile(), {
          label: "credential file",
          platform: "win32",
          spawn,
          tmpDir,
        }),
      /DACL is empty or could not be read/,
    );
  });

  it("fails closed when icacls cannot report an ACL at all", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: (args) => {
        const saveIndex = args.indexOf("/save");
        if (saveIndex !== -1) fs.writeFileSync(args[saveIndex + 1], Buffer.from("", "utf16le"));
        return { status: 0 };
      },
    });
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(targetFile(), {
          label: "credential file",
          platform: "win32",
          spawn,
          tmpDir,
        }),
      /did not report a DACL/,
    );
  });

  it("refuses a symlink or non-regular path on every platform", () => {
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(tmpDir, {
          label: "credential file",
          platform: "linux",
        }),
      /must be a regular non-symlink file/,
    );
  });

  it("reports a missing path as a stat failure", () => {
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(path.join(tmpDir, "absent"), {
          label: "credential file",
        }),
      /failed to stat credential file/,
    );
  });

  // skip-reason: platform - requires a real POSIX filesystem
  it("refuses a group/other-readable file on POSIX", { skip: IS_WIN32 }, () => {
    const filePath = targetFile();
    fs.chmodSync(filePath, 0o644);
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(filePath, {
          label: "credential file",
          platform: "linux",
        }),
      /readable by group\/other/,
    );
  });

  // skip-reason: platform - requires a real Windows filesystem ACL
  it("enforces a real restricted ACL end to end on win32", { skip: !IS_WIN32 }, () => {
    const filePath = targetFile();
    platform.applyRestrictivePermissions(filePath);
    const result = platform.assertRestrictivePermissions(filePath, {
      label: "credential file",
      requireProtected: true,
    });
    assert.equal(result.mechanism, "windows-acl");
    assert.match(platform.readWindowsSddl(filePath), /^D:P/);
  });

  it("refuses a well-formed allowlisted DACL when the owner is untrusted", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`),
      powershell: () => ({ stdout: "S-1-5-21-9-9-9-9999\r\n" }),
    });
    assert.throws(
      () =>
        platform.assertRestrictivePermissions(targetFile(), {
          label: "credential file",
          platform: "win32",
          spawn,
          tmpDir,
        }),
      /owner is S-1-5-21-9-9-9-9999.*not one of the trusted owners/s,
    );
  });

  it("reads the owner via .NET's SID-typed GetOwner rather than a localized display name", () => {
    const spawn = fakeSpawn({
      whoami: whoamiHandler,
      icacls: icaclsSaveHandler(`D:PAI(A;;FA;;;${OWN_SID})(A;;FA;;;SY)`),
      powershell: (args) => {
        assert.ok(args.includes("-Command"));
        assert.match(args[args.length - 1], /GetOwner\(\[System\.Security\.Principal\.SecurityIdentifier\]\)/);
        return { stdout: `${OWN_SID}\r\n` };
      },
    });
    const result = platform.assertRestrictivePermissions(targetFile(), {
      label: "credential file",
      platform: "win32",
      spawn,
      tmpDir,
    });
    assert.equal(result.mechanism, "windows-acl");
  });
});

describe("platform: owner check under PowerShell Constrained Language Mode", () => {
  const owner = (stdout) => platform.readWindowsOwnerSid("C:\\state\\credential", {
    spawn: fakeSpawn({ powershell: () => ({ stdout }) }),
  });

  it("reads the owner from the security descriptor text", () => {
    const rest = "G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)\r\n";
    assert.equal(owner(`sddl=O:SY${rest}`), platform.SYSTEM_SID);
    assert.equal(owner(`sddl=O:BA${rest}`), platform.ADMINISTRATORS_SID);
    assert.equal(owner(`sddl=O:${OWN_SID}${rest}`), OWN_SID);
    assert.equal(owner(`sddl=O:${OWN_SID}`), OWN_SID);
  });

  it("refuses an absent, ambiguous or malformed owner", () => {
    for (const sddl of [
      "", // Get-Acl returned no descriptor
      "G:SYD:P(A;;FA;;;S-1-5-18)", // the only SID belongs to an access entry
      "D:P(A;;FA;;;SY)O:SY", // the owner is not where the format puts it
      "O:LAG:SYD:P(A;;FA;;;SY)", // built-in Administrator, not one fixed SID
      "O:DAG:SYD:P(A;;FA;;;SY)",
      "O:SYSTEMG:SYD:P(A;;FA;;;SY)",
      "O:S-1-5-18xG:SYD:P(A;;FA;;;SY)",
      "O:G:SYD:P(A;;FA;;;SY)",
    ]) {
      assert.throws(() => owner(`sddl=${sddl}\r\n`), /could not parse an owner SID/, sddl);
    }
  });

  it("does not search for a SID inside unexpected output", () => {
    for (const stdout of ["", "O:SYG:SYD:P(A;;FA;;;S-1-5-18)", "owner S-1-5-18", "S-1-5-18 S-1-5-32-544"]) {
      assert.throws(() => owner(stdout), /could not parse an owner SID/, stdout);
    }
  });

  // skip-reason: platform - requires Windows PowerShell and a real Windows filesystem ACL
  it("gives the same decisions as Full Language Mode on real win32 files", { skip: !IS_WIN32 }, () => {
    const spawn = spawnInConstrainedLanguage;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-owner-é [x] $p "));
    const filePath = path.join(dir, "credential");
    try {
      fs.writeFileSync(filePath, "x");
      platform.applyRestrictivePermissions(filePath, { spawn });
      const check = platform.assertRestrictivePermissions(filePath, { label: "credential file", requireProtected: true, spawn });
      assert.equal(check.mechanism, "windows-acl");
      assert.equal(platform.readWindowsOwnerSid(filePath, { spawn }), platform.readWindowsOwnerSid(filePath));

      const foreign = process.env.SystemRoot || "C:\\Windows"; // owned by TrustedInstaller
      assert.equal(platform.readWindowsOwnerSid(foreign, { spawn }), platform.readWindowsOwnerSid(foreign));
      const allowed = new Set([platform.SYSTEM_SID, platform.ADMINISTRATORS_SID, platform.currentUserSid()]);
      assert.throws(() => platform.assertTrustedOwner(foreign, allowed, { spawn }), /not one of the trusted owners/);
      assert.throws(() => platform.readWindowsOwnerSid(path.join(dir, "missing"), { spawn }), /powershell exited 1/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("platform: reuse of a verified owner", () => {
  const allowed = new Set([platform.SYSTEM_SID, platform.ADMINISTRATORS_SID, OWN_SID]);
  let dir;
  let file;
  let now;
  let owner;
  let spawn;
  const reads = () => spawn.calls.length;
  const check = (target = file) => platform.assertTrustedOwner(target, allowed, { spawn, useCache: true, now: () => now });

  beforeEach(() => {
    platform.resetPlatformCaches();
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-owner-reuse-"));
    file = path.join(dir, "credential");
    fs.writeFileSync(file, "x");
    now = Date.now() + 5000;
    owner = OWN_SID;
    spawn = fakeSpawn({ powershell: () => ({ stdout: `${owner}\r\n` }) });
  });
  afterEach(() => {
    platform.resetPlatformCaches();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("reads the owner once for an unchanged object", () => {
    assert.equal(check(), OWN_SID);
    assert.equal(check(), OWN_SID);
    assert.equal(reads(), 1);
  });

  it("reads the owner again after a change", () => {
    check();
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    fs.writeFileSync(file, "new content");
    owner = "S-1-5-21-9-9-9-1002";
    assert.throws(() => check(), /not one of the trusted owners/);
  });

  it("does not keep the owner of an object that has just changed", () => {
    now = Number(fs.statSync(file, { bigint: true }).ctimeNs / 1_000_000n) + 999;
    check();
    check();
    assert.equal(reads(), 2);
    now += 1;
    check();
    check();
    assert.equal(reads(), 3);
  });

  it("reads the owner again for a replaced file and after one minute", () => {
    check();
    const next = path.join(dir, "next");
    fs.writeFileSync(next, "x");
    fs.renameSync(next, file);
    check();
    assert.equal(reads(), 2);
    now += 59_999;
    check();
    assert.equal(reads(), 2);
    now += 1;
    owner = "S-1-5-21-9-9-9-1002";
    assert.throws(() => check(), /not one of the trusted owners/);
  });

  it("never keeps an untrusted owner or a failed read", () => {
    owner = "S-1-5-21-9-9-9-1002";
    assert.throws(() => check(), /not one of the trusted owners/);
    owner = "";
    assert.throws(() => check(), /could not parse an owner SID/);
    owner = OWN_SID;
    assert.equal(check(), OWN_SID);
    assert.equal(reads(), 3);
  });

  it("checks a kept owner against the principals of the current call", () => {
    check();
    assert.throws(
      () => platform.assertTrustedOwner(file, new Set([platform.SYSTEM_SID]), { spawn, useCache: true, now: () => now }),
      /not one of the trusted owners/,
    );
  });

  // skip-reason: platform - requires Windows PowerShell and a real Windows filesystem ACL
  it("still refuses a foreign access entry on a kept owner on real win32 files", { skip: !IS_WIN32 }, () => {
    platform.applyRestrictivePermissions(file);
    platform.assertRestrictivePermissions(file, { label: "credential file" });
    const icacls = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "icacls.exe");
    assert.equal(spawnSync(icacls, [file, "/grant", "*S-1-1-0:(R)"], { windowsHide: true }).status, 0);
    assert.throws(() => platform.assertRestrictivePermissions(file, { label: "credential file" }), /grants access to S-1-1-0/);
  });
});

describe("platform: durability limits", () => {
  beforeEach(() => durability.resetDurabilityLimits());
  afterEach(() => durability.resetDurabilityLimits());

  it("reports a successful directory fsync as durable with no limit", () => {
    const result = durability.fsyncDirectorySync("/state", {
      platform: "linux",
      fsImpl: { openSync: () => 7, fsyncSync: () => {}, closeSync: () => {} },
    });
    assert.deepEqual(result, { durable: true, limit: null });
    assert.deepEqual(durability.getDurabilityLimits(), []);
    assert.deepEqual(durability.durabilityMetadataEntries(), []);
  });

  it("records the win32 directory-fsync limitation instead of swallowing it", () => {
    const result = durability.fsyncDirectorySync("C:\\state", {
      platform: "win32",
      fsImpl: {
        openSync: () => {
          throw Object.assign(new Error("EISDIR"), { code: "EISDIR" });
        },
        fsyncSync: () => {},
        closeSync: () => {},
      },
    });
    assert.equal(result.durable, false);
    assert.equal(result.limit.code, durability.DIRECTORY_FSYNC_UNSUPPORTED);
    assert.match(result.limit.detail, /atomic but not power-loss durable/);
    assert.deepEqual(durability.durabilityMetadataEntries(), [
      { name: "durabilityLimit_directory_fsync_unsupported", value: true },
      { name: "durabilityLimit_directory_fsync_unsupported_platform", value: "win32" },
    ]);
  });

  it("counts repeat occurrences of one limitation once in metadata", () => {
    const fsImpl = {
      openSync: () => {
        throw Object.assign(new Error("EPERM"), { code: "EPERM" });
      },
      fsyncSync: () => {},
      closeSync: () => {},
    };
    durability.fsyncDirectorySync("C:\\a", { platform: "win32", fsImpl });
    durability.fsyncDirectorySync("C:\\b", { platform: "win32", fsImpl });
    const limits = durability.getDurabilityLimits();
    assert.equal(limits.length, 1);
    assert.equal(limits[0].occurrences, 2);
  });

  it("records the limitation from the promise-based deploy path too", async () => {
    const result = await durability.fsyncDirectory(
      {
        open: async () => {
          throw Object.assign(new Error("EPERM"), { code: "EPERM" });
        },
      },
      "C:\\state",
      { platform: "win32" },
    );
    assert.equal(result.durable, false);
    assert.equal(result.limit.code, durability.DIRECTORY_FSYNC_UNSUPPORTED);
  });

  it("still closes the handle after a successful promise-based fsync", async () => {
    let closed = false;
    const result = await durability.fsyncDirectory(
      {
        open: async () => ({
          sync: async () => {},
          close: async () => {
            closed = true;
          },
        }),
      },
      "/state",
    );
    assert.deepEqual(result, { durable: true, limit: null });
    assert.equal(closed, true);
  });
});

describe("platform: clearWindowsServiceBootstrapToken", () => {
  const subkey = "SYSTEM\\CurrentControlSet\\Services\\TokenTimerAgent";
  const digest = Buffer.alloc(32, 0xa5).toString("base64");
  const ready = (owner, snapshot = digest) => ({ state: "ready", owner, digest: snapshot });
  const options = { configDir: "C:\\state", platform: "win32" };

  function registrySpawn(read, write = { state: "cleared" }) {
    const calls = [];
    const spawn = (file, args, launch) => {
      assert.equal(path.basename(file).toLowerCase(), "powershell.exe");
      assert.deepEqual(args.slice(0, 3), ["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
      assert.equal(launch.encoding, "utf8");
      assert.deepEqual(launch.stdio, ["ignore", "pipe", "ignore"]);
      const snapshot = launch.env.TOKENTIMER_BOOTSTRAP_REGISTRY_SNAPSHOT;
      calls.push({ subkey: launch.env.TOKENTIMER_BOOTSTRAP_REGISTRY_SUBKEY, snapshot, args });
      assert.ok(!Object.keys(launch.env).some(key => /^TOKENTIMER_AGENT_BOOTSTRAP_TOKEN(?:_ID)?$/i.test(key)));
      return { status: 0, stdout: JSON.stringify(snapshot ? write : read) };
    };
    return Object.assign(spawn, { calls });
  }

  it("uses a Unicode owner and scrubs only the selected generation's existing service", () => {
    const serviceName = `TokenTimerAgent-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`;
    const owner = "C:\\phase-é [literal]\\state";
    const spawn = registrySpawn(ready(owner));
    const result = platform.clearWindowsServiceBootstrapToken({
      configDir: "C:/phase-é [literal]/state/", serviceName, platform: "win32", spawn,
    });
    assert.deepEqual(result, { attempted: true, cleared: true });
    assert.deepEqual(spawn.calls.map(call => [call.subkey, call.snapshot]), [
      [subkey + "-" + "a".repeat(64), ""],
      [subkey + "-" + "a".repeat(64), digest],
    ]);
    const script = Buffer.from(spawn.calls[0].args[3], "base64").toString("utf16le");
    assert.match(script, /OpenSubKey\(/);
    assert.doesNotMatch(script, /CreateSubKey|reg\.exe/);
    assert.match(script, /GetValueKind\('Environment'\).*RegistryValueKind\]::MultiString/);
    assert.match(script, /SetValue\('Environment', \$retained, \[Microsoft\.Win32\.RegistryValueKind\]::MultiString\)/);
    assert.match(script, /TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=/);
    assert.match(script, /TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID=/);
  });

  it("rejects malformed service names without querying the registry", () => {
    for (const serviceName of [null, "", "OtherService", "TokenTimerAgent-", "TokenTimerAgent-" + "A".repeat(64),
      "TokenTimerAgent-" + "a".repeat(63), "TokenTimerAgent-" + "a".repeat(64) + "\\Other",
      "TokenTimerAgent-" + "a".repeat(64) + "\n", "TokenTimerAgent-" + "a".repeat(64) + "\0",
      "TokenTimerAgent\\Other", "../TokenTimerAgent", "TokenTimerAgent\nOther"]) {
      const spawn = registrySpawn({});
      const result = platform.clearWindowsServiceBootstrapToken({ ...options, serviceName, spawn });
      assert.deepEqual(result, { attempted: false, cleared: false, reason: "invalid Windows service name" });
      assert.deepEqual(spawn.calls, []);
    }
  });

  it("refuses a non-owning or ambiguous service config", () => {
    for (const state of [ready("C:\\foreign\\state"), ready("c:\\state"), { state: "owner-mismatch" }]) {
      const spawn = registrySpawn(state);
      const result = platform.clearWindowsServiceBootstrapToken({ ...options, spawn });
      assert.equal(result.reason, "service config directory does not match this agent");
      assert.deepEqual(spawn.calls.map(call => call.snapshot), [""]);
    }
  });

  it("refuses unsafe caller paths without querying the registry", () => {
    for (const configDir of [undefined, "state", "C:state", "\\state", "\\\\?\\C:\\state", "C:\\state\nother"]) {
      const spawn = registrySpawn({});
      assert.equal(platform.clearWindowsServiceBootstrapToken({ ...options, configDir, spawn }).attempted, false);
      assert.equal(spawn.calls.length, 0);
    }
  });

  it("avoids writes for an absent key or value, an ambiguous REG_MULTI_SZ, or a value already scrubbed", () => {
    const cases = [
      [{ state: "missing" }, "no service Environment registry value is present"],
      [{ state: "invalid" }, "service Environment is not an unambiguous REG_MULTI_SZ"],
      [ready("C:\\state", null), "registry value already has no token"],
    ];
    for (const [state, reason] of cases) {
      const spawn = registrySpawn(state);
      assert.deepEqual(platform.clearWindowsServiceBootstrapToken({ ...options, spawn }), {
        attempted: true, cleared: false, reason,
      });
      assert.deepEqual(spawn.calls.map(call => call.snapshot), [""]);
    }
  });

  it("does not confirm a clear after the typed environment changes before the write", () => {
    for (const state of ["changed", "invalid", "missing", "owner-mismatch"]) {
      const spawn = registrySpawn(ready("C:\\state"), { state });
      const result = platform.clearWindowsServiceBootstrapToken({ ...options, spawn });
      assert.deepEqual(result, {
        attempted: true, cleared: false, reason: "service Environment changed before the registry update",
      });
      assert.deepEqual(spawn.calls.map(call => call.snapshot), ["", digest]);
    }
  });

  it("confirms the approved owner instead of a digest in Constrained Language Mode", () => {
    const restricted = (owner, hasToken = true) => ({
      state: "ready", ownerCodeUnits: Array.from({ length: owner.length }, (_, i) => owner.charCodeAt(i)), hasToken,
    });
    const configDir = "C:\\phase-é 🔑\\state";
    const run = (state, write) => {
      const spawn = registrySpawn(state, write);
      const result = platform.clearWindowsServiceBootstrapToken({ ...options, configDir, spawn });
      return { result, snapshots: spawn.calls.map(call => call.snapshot) };
    };
    assert.deepEqual(run(restricted(configDir)), {
      result: { attempted: true, cleared: true }, snapshots: ["", `owner=${configDir}`],
    });
    assert.deepEqual(run(restricted("C:\\foreign\\state")), {
      result: { attempted: true, cleared: false, reason: "service config directory does not match this agent" }, snapshots: [""],
    });
    for (const hasToken of [false, null, "true"]) {
      const { result, snapshots } = run(restricted(configDir, hasToken));
      assert.equal(result.cleared, false);
      assert.deepEqual(snapshots, [""]);
    }
    assert.equal(run(restricted(configDir), { state: "changed" }).result.cleared, false);
  });

  it("reports unsupported native output, launch failures and write failures without exposing details", () => {
    const readers = [
      [() => { throw Object.assign(new Error("sensitive"), { code: "ENOENT" }); }, "PowerShell is not available on this host"],
      [() => ({ status: 1, stdout: "ttboot-sensitive", stderr: "private" }), "could not read the Windows service Environment"],
      [() => ({ status: 0, stdout: "ttboot-sensitive" }), "could not read the Windows service Environment"],
      [registrySpawn(ready("C:\\state", "ttboot-sensitive")), "could not read the Windows service Environment"],
      [registrySpawn(ready("C:\\state"), { state: "unavailable", error: "ttboot-sensitive" }), "could not update the Windows service Environment"],
    ];
    for (const [spawn, reason] of readers) {
      assert.deepEqual(platform.clearWindowsServiceBootstrapToken({ ...options, spawn }), {
        attempted: true, cleared: false, reason,
      });
    }
  });

  it("is a no-op on a non-Windows platform", () => {
    const spawn = fakeSpawn({});
    assert.deepEqual(platform.clearWindowsServiceBootstrapToken({ configDir: "/state", platform: "linux", spawn }), {
      attempted: false, cleared: false, reason: "not running on Windows",
    });
    assert.deepEqual(spawn.calls, []);
  });
});
