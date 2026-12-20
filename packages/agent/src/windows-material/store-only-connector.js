"use strict";
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const childProcess = require("node:child_process");
const { acquireStoreLock, computeSha1ThumbprintFromPem } = require("../windows-cert-store");
const { windowsSystem32Tool } = require("../platform");
const { writeProtectedJson, readProtectedFile, protectDirectory, failure } = require("../material-store");
const { makePkcs12 } = require("./pkcs12");

// Called only after local policy and signed intent have both been admitted.
function createStoreOnlyConnector({
  binding,
  stateDir,
  execFileImpl = childProcess.execFile,
  io = { writeProtectedJson, readProtectedFile, protectDirectory },
  lockFactory = acquireStoreLock,
}) {
  const powershellPath = path.join(path.dirname(windowsSystem32Tool("cmd")), "WindowsPowerShell", "v1.0", "powershell.exe");
  const staging = path.join(stateDir, "material-windows-store-staging");

  async function invoke(operation, bundle, signal) {
    const file = path.join(staging, `${crypto.randomUUID()}.json`);
    let pfx;
    try {
      const input = {
        operation,
        store: "My",
        serviceAccountSids: binding.serviceAccountSids,
        thumbprint: computeSha1ThumbprintFromPem(bundle.certificatePem),
        fingerprint: bundle.fingerprintSha256,
      };
      if (operation === "import") {
        input.password = crypto.randomBytes(32).toString("hex");
        pfx = makePkcs12(bundle, input.password);
        input.pfx = pfx.toString("base64");
      }
      io.writeProtectedJson(file, input);

      const args = ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "store-connector.ps1"), "-InputFile", file];
      const options = {
        windowsHide: true,
        timeout: 60000,
        maxBuffer: 16384,
        encoding: "utf8",
        signal,
        env: { ...process.env, PSModulePath: path.join(path.dirname(powershellPath), "Modules") },
      };
      await new Promise((resolve, reject) => {
        execFileImpl(powershellPath, args, options, (error, stdout) => {
          if (!error) {
            try {
              if (JSON.parse(stdout.trim()).ok === true) return resolve();
            } catch {
              // Treat malformed output as a failed operation.
            }
          }
          reject(failure(`material_windows_${operation}_failed`));
        });
      });
      return true;
    } finally {
      pfx?.fill(0);
      fs.rmSync(file, { force: true });
    }
  }

  async function withLock(work) {
    const lock = lockFactory(stateDir, "My");
    try {
      return await lock.run(async (signal) => {
        io.protectDirectory(staging);
        for (const name of fs.readdirSync(staging)) {
          if (!/^[a-f0-9-]{36}\.json(?:\.[a-f0-9]{24}\.tmp)?$/.test(name)) continue;
          const file = path.join(staging, name);
          io.readProtectedFile(file, 512 * 1024);
          fs.unlinkSync(file);
        }
        return work(signal);
      });
    } finally {
      lock.release();
    }
  }

  return {
    withLock,
    import: (bundle, signal) => invoke("import", bundle, signal),
    verify: (bundle, signal) => invoke("verify", bundle, signal),
  };
}

module.exports = { createStoreOnlyConnector };
