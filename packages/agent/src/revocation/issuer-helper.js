"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { resolveHelperPath } = require("./helper");
const { executeRevocation } = require("./issuer-journal");
const { createScanChecker } = require("./observation");

// Validate local selection independently of the signed request: the caller
// supplies the approved local path and must verify the issuing receipt.
function validateAccountDirectory(stateDir, selected, accountId) {
  if (!path.isAbsolute(stateDir) || !path.isAbsolute(selected) || !/^[A-Za-z0-9_-]{1,128}$/.test(accountId) || path.basename(selected) !== accountId) throw new Error("Invalid account directory");
  const root = path.join(stateDir, "acme", "certbot", "config", "accounts");
  const relative = path.relative(root, selected);
  if (!relative || relative.startsWith(`..${path.sep}`) || relative === ".." || path.isAbsolute(relative)) throw new Error("Account outside Certbot state");
  let current = stateDir;
  for (const part of path.relative(stateDir, selected).split(path.sep)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.geteuid() || (stat.mode & 0o022)) throw new Error("Unsafe account directory");
  }
  return selected;
}

function invokeHelper({ target, assertClaim, signal, timeoutMs, spawnImpl = spawn }) {
  const fields = ["accountDirectory", "accountId", "accountUri", "directoryUrl", "approvedOrigin", "certificatePem", "certificateSha256", "issuerPem", "issuerSha256", "reason"];
  const request = Object.fromEntries(fields.map((key) => [key, target[key]]));
  const unknown = { status: "outcome_unknown" };
  if (signal?.aborted || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000 || Buffer.byteLength(JSON.stringify(request)) > 65536) return Promise.resolve({ status: "pre_send_failure" });
  return new Promise((resolve) => {
    let child, done = false, output = "", bytes = 0, phase = "waiting", final = null;
    const stop = () => { try { child?.kill("SIGKILL"); } catch (_) {} };
    const finish = (result, kill = false) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      if (kill) stop();
      child?.stdin.destroy();
      child?.stdout.destroy();
      resolve(result);
    };
    const abort = () => finish(unknown, true);
    const timer = setTimeout(abort, timeoutMs);
    try {
      child = spawnImpl(resolveHelperPath(), ["acme-revoke"], { stdio: ["pipe", "pipe", "ignore"], shell: false, env: {} });
      child.once("error", () => finish(unknown, true));
      child.stdin.on("error", () => finish(unknown, true));
      child.stdout.on("error", () => finish(unknown, true));
      child.stdout.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > 16384) return finish(unknown, true);
        output += chunk.toString("utf8");
        let newline;
        while ((newline = output.indexOf("\n")) >= 0 && !done) {
          const line = output.slice(0, newline); output = output.slice(newline + 1);
          let message; try { message = JSON.parse(line); } catch (_) { finish(unknown, true); return; }
          if (!message || typeof message !== "object" || Array.isArray(message)) { finish(unknown, true); return; }
          if (phase === "waiting" && Object.keys(message).length === 1 && message.stage === "before_send") {
            phase = "checking";
            Promise.resolve().then(assertClaim).then(() => {
              if (done || phase !== "checking" || signal?.aborted) return;
              phase = "authorized";
              child.stdin.end('{"authorized":true}\n');
            }, () => finish({ status: "pre_send_failure" }, true));
          } else if ((phase === "waiting" || phase === "authorized") && Object.keys(message).length === 1 && ["pre_send_failure", "outcome_unknown", "ca_accepted", "ca_rejected"].includes(message.status) && (phase === "authorized" || message.status === "pre_send_failure")) {
            phase = "final"; final = message;
          } else { finish(unknown, true); return; }
        }
      });
      child.once("close", (code) => finish(code === 0 && phase === "final" && !output.trim() ? final : unknown));
      child.stdin.write(`${JSON.stringify(request)}\n`);
      signal?.addEventListener("abort", abort, { once: true });
      if (signal?.aborted) abort();
    } catch (_) { finish(unknown, true); }
  });
}

async function executeWithHelper({ stateDir, identity, approvedAccountDirectory, assertClaim, observedRevocation, checkStatus, signal, timeoutMs = 65000, spawnImpl = spawn }) {
  if (process.platform !== "linux") return { status: "refused", detail: "unsupported platform" };
  if (identity.accountDirectory !== approvedAccountDirectory) {
    return { status: "refused", detail: "account directory unavailable" };
  }
  const observe = checkStatus ?? (async (target) => {
    const checker = await createScanChecker(observedRevocation);
    return checker ? checker({
      certificatePem: target.certificatePem,
      fingerprintSha256: target.certificateSha256,
      intermediateCertificates: [target.issuerPem],
    }) : { state: "disabled" };
  });
  return executeRevocation({
    stateDir, identity, assertClaim, checkStatus: observe,
    send: (target) => {
      try {
        validateAccountDirectory(stateDir, approvedAccountDirectory, target.accountId);
      } catch (_) {
        return { status: "pre_send_failure" };
      }
      return invokeHelper({ target, assertClaim, signal, timeoutMs, spawnImpl });
    },
  });
}

module.exports = { executeWithHelper };
