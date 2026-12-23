"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { rootCertificates } = require("node:tls");

const platform = require("./index.js");
const { listHttpSysBindings, listMachineStoreCertificates } = require("../windows-discovery");
const { fetchRawCertificateDerByThumbprint } = require("../discovery/windows.js");
const { freshWindowsIntermediates } = require("../revocation/config.js");
const { inspectStoreOnlyCertificate } = require("../windows-cert-store/store-only.js");
const { restrictToConstrainedLanguage } = require("../../scripts/constrained-language-spawn.js");

const CMDLETS = ["Get-Acl", "ConvertTo-Json", "Get-ChildItem", "Get-Item", "Get-ItemProperty", "Test-Path", "New-Object", "Out-Null"];

describe("PowerShell module loading", () => {
  // skip-reason: platform - requires Windows PowerShell
  it("uses only the modules of Windows on real win32 commands", { skip: process.platform !== "win32" }, async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-modules-"));
    const marker = path.join(dir, "loaded");
    try {
      // A module that automatic loading finds before those of Windows.
      fs.mkdirSync(path.join(dir, "Decoy"));
      fs.writeFileSync(path.join(dir, "Decoy", "Decoy.psm1"),
        `[IO.File]::WriteAllText($env:TT_DECOY_MARKER, 'loaded')\n${CMDLETS.map((name) => `function ${name} { throw 'decoy' }`).join("\n")}\n`);
      fs.writeFileSync(path.join(dir, "Decoy", "Decoy.psd1"),
        `@{ RootModule = 'Decoy.psm1'; ModuleVersion = '1.0'; FunctionsToExport = @(${CMDLETS.map((name) => `'${name}'`).join(", ")}) }\n`);
      const withDecoy = (options) => ({ ...options, env: { ...(options.env ?? process.env), PSModulePath: dir, TT_DECOY_MARKER: marker } });

      const control = childProcess.spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Get-Acl ."],
        withDecoy({ encoding: "utf8", windowsHide: true }));
      assert.match(control.stderr, /decoy/, "automatic loading must find the decoy, or this test proves nothing");
      assert.ok(fs.existsSync(marker));

      for (const [mode, prepare] of [["full", (args) => args], ["constrained", restrictToConstrainedLanguage]]) {
        const powershell = (file) => path.win32.basename(file).toLowerCase().replace(/\.exe$/, "") === "powershell";
        const spawn = (file, args, options) => powershell(file)
          ? childProcess.spawnSync(file, prepare(args), withDecoy(options)) : childProcess.spawnSync(file, args, options);
        const execFileImpl = (file, args, options, callback) => powershell(file)
          ? childProcess.execFile(file, prepare(args), withDecoy(options), callback) : childProcess.execFile(file, args, options, callback);
        const run = (file, args, options) => new Promise((resolve, reject) => {
          execFileImpl(file, args, options, (error, stdout) => (error ? reject(error) : resolve({ stdout })));
        });
        const commands = {
          "owner check": () => assert.match(platform.readWindowsOwnerSid(process.env.SystemRoot, { spawn }), /^S-1-/),
          "service token": () => assert.match(platform.clearWindowsServiceBootstrapToken({
            configDir: "C:\\absent", serviceName: `TokenTimerAgent-${"0".repeat(64)}`, spawn,
          }).reason, /no service Environment registry value/),
          "certificate store": async () => assert.equal((await listMachineStoreCertificates({ store: "CA", execFileImpl })).ok, true),
          "http.sys bindings": async () => assert.equal((await listHttpSysBindings({ execFileImpl })).ok, true),
          "store fingerprints": () => {
            const warnings = [];
            const found = fetchRawCertificateDerByThumbprint({ storeName: "Root", spawn, onWarning: (message) => warnings.push(message) });
            assert.deepEqual(warnings, []);
            assert.ok(found.size > 0);
          },
          "trust stores": () => freshWindowsIntermediates({ run }),
          // The key checks of this command need Full Language Mode.
          ...(mode === "full" ? { "stored certificate": async () => assert.equal((await inspectStoreOnlyCertificate({
            certificatePem: rootCertificates[0], containerName: "tokentimer-absent-00000000", execFileImpl,
          })).status, "absent") } : {}),
        };
        for (const [name, command] of Object.entries(commands)) {
          await t.test(`${name}, ${mode} language`, async () => {
            fs.rmSync(marker, { force: true });
            await command();
            assert.equal(fs.existsSync(marker), false, "a module outside Windows was loaded");
          });
        }
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
