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

// At most three POSTs, each preceded by its own confirmed claim. Only a
// rejection answered by the CA lets the helper send again.
const MAX_AUTHORIZATIONS = 3;
const FINAL_STATUSES = ["pre_send_failure", "outcome_unknown", "ca_accepted", "ca_rejected"];

function invokeHelper({ target, assertClaim, signal, timeoutMs, spawnImpl = spawn }) {
  const fields = ["accountDirectory", "accountId", "accountUri", "directoryUrl", "approvedOrigin", "certificatePem", "certificateSha256", "issuerPem", "issuerSha256", "reason"];
  const request = Object.fromEntries(fields.map((key) => [key, target[key]]));
  const unknown = { status: "outcome_unknown" };
  if (signal?.aborted || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000 || Buffer.byteLength(JSON.stringify(request)) > 65536) return Promise.resolve({ status: "pre_send_failure" });
  return new Promise((resolve) => {
    let child, done = false, output = "", bytes = 0, authorizations = 0, checking = false, final = null;
    const stop = () => { try { child?.kill("SIGKILL"); } catch (_) {} };
    // Without an authorization in flight nothing more was sent: before the first
    // one no POST has left, and after it the CA rejected every earlier POST.
    const notInFlight = () => (authorizations === 0 ? { status: "pre_send_failure" } : { status: "ca_rejected" });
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
    // A final answer already received stands.
    const abort = () => finish(final ?? (checking || authorizations === 0 ? notInFlight() : unknown), true);
    const timer = setTimeout(abort, timeoutMs);
    try {
      child = spawnImpl(resolveHelperPath(), ["acme-revoke"], { stdio: ["pipe", "pipe", "ignore"], shell: false, env: {} });
      child.once("error", abort);
      // "close" settles a final answer already received.
      child.stdin.on("error", () => { if (!final) abort(); });
      child.stdout.on("error", () => finish(unknown, true));
      child.stdout.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > 16384) return finish(unknown, true);
        output += chunk.toString("utf8");
        let newline;
        while ((newline = output.indexOf("\n")) >= 0 && !done) {
          const line = output.slice(0, newline); output = output.slice(newline + 1);
          let message; try { message = JSON.parse(line); } catch (_) { finish(unknown, true); return; }
          if (!message || typeof message !== "object" || Array.isArray(message) || Object.keys(message).length !== 1) { finish(unknown, true); return; }
          if (message.stage === "before_send") {
            if (checking || final || authorizations >= MAX_AUTHORIZATIONS) { finish(unknown, true); return; }
            checking = true;
            Promise.resolve().then(assertClaim).then(() => {
              if (done) return;
              checking = false;
              authorizations++;
              child.stdin.write('{"authorized":true}\n');
            }, () => finish(notInFlight(), true));
          } else if (FINAL_STATUSES.includes(message.status) && !checking && !final) {
            // The helper's deadline can pass while it waits for its first
            // authorization. It then sends nothing and says so.
            const plausible = message.status === "pre_send_failure" ? authorizations <= 1 : authorizations > 0;
            if (!plausible) { finish(unknown, true); return; }
            final = message;
            child.stdin.end();
          } else { finish(unknown, true); return; }
        }
      });
      child.once("close", (code) => {
        if (final || output.trim()) finish(code === 0 && final && !output.trim() ? final : unknown);
        else abort();
      });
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
    verifyDirectory: () => validateAccountDirectory(stateDir, approvedAccountDirectory, identity.accountId),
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
