"use strict";

// A permanent, per-leaf send fence. An incomplete file is deliberately a
// fence too: it must never be removed or interpreted as permission to send.
const fs = require("node:fs");
const path = require("node:path");
const { createHash, X509Certificate } = require("node:crypto");

function syncDirectory(dir) {
  const fd = fs.openSync(dir, "r");
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function privateOwner(stat) {
  return typeof process.geteuid === "function" && stat.uid === process.geteuid() && (stat.mode & 0o077) === 0;
}

function cert(pem) {
  const parsed = new X509Certificate(pem);
  return { pem: parsed.toString(), sha256: createHash("sha256").update(parsed.raw).digest("hex") };
}

function snapshot(identity) {
  const fields = ["workspaceId", "registrationId", "agentId", "jobId", "operationId", "accountId", "accountUri", "accountDirectory", "directoryUrl", "approvedOrigin"];
  const result = { version: 1 };
  for (const field of fields) {
    if (typeof identity?.[field] !== "string" || !identity[field] || identity[field].length > 2048) throw new Error(`Invalid ${field}`);
    result[field] = identity[field];
  }
  if (!Number.isInteger(identity.reason) || identity.reason < 0 || identity.reason > 10 || identity.reason === 7) throw new Error("Invalid reason");
  result.reason = identity.reason;
  const leaf = cert(identity.certificatePem);
  const issuer = cert(identity.issuerPem);
  result.certificatePem = leaf.pem;
  result.certificateSha256 = leaf.sha256;
  result.issuerPem = issuer.pem;
  result.issuerSha256 = issuer.sha256;
  return Object.freeze(result);
}

/** A callback must throw on a lost claim; `send` must enforce outbound policy. */
async function executeRevocation({ stateDir, identity, assertClaim, send, checkStatus }) {
  if (typeof assertClaim !== "function" || typeof send !== "function" || typeof checkStatus !== "function") throw new Error("Missing callbacks");
  const target = snapshot(identity);
  try {
    const root = fs.lstatSync(stateDir);
    if (!path.isAbsolute(stateDir) || !root.isDirectory() || root.isSymbolicLink() || !privateOwner(root)) throw new Error("Unsafe state directory");
  } catch (_) { return { status: "refused", detail: "journal unavailable" }; }
  const dir = path.join(stateDir, "issuer-revocation-journal");
  const file = path.join(dir, `${target.certificateSha256}.json`);
  try { await assertClaim(); } catch (_) { return { status: "refused", detail: "claim unavailable" }; }
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if (error.code !== "EEXIST") return { status: "refused", detail: "claim or journal unavailable" };
  }
  try {
    syncDirectory(stateDir);
    const info = fs.lstatSync(dir);
    if (!info.isDirectory() || info.isSymbolicLink() || !privateOwner(info)) throw new Error("Unsafe journal directory");
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(target));
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    syncDirectory(dir);
  } catch (error) {
    if (error.code !== "EEXIST") return { status: "refused", detail: "journal unavailable" };
    try {
      const info = fs.lstatSync(file);
      if (!info.isFile() || info.isSymbolicLink() || !privateOwner(info) || info.nlink !== 1 || info.size > 65536) throw new Error("Unsafe journal");
      const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
      let stored;
      try {
        const opened = fs.fstatSync(fd);
        if (!opened.isFile() || !privateOwner(opened) || opened.nlink !== 1 || opened.size > 65536 || opened.ino !== info.ino || opened.dev !== info.dev) throw new Error("Unsafe journal");
        stored = JSON.parse(fs.readFileSync(fd, "utf8"));
      } finally { fs.closeSync(fd); }
      if (JSON.stringify(stored) !== JSON.stringify(target)) return { status: "refused", detail: "request identity mismatch" };
      await assertClaim();
      return { status: "status_only", observation: await checkStatus(Object.freeze(stored)) };
    } catch (_) { return { status: "refused", detail: "journal or status unavailable" }; }
  }
  try { await assertClaim(); } catch (_) { return { status: "refused", detail: "claim lost before send" }; }
  try {
    const result = await send(target);
    if (!["pre_send_failure", "outcome_unknown", "ca_accepted", "ca_rejected"].includes(result?.status)) return { status: "outcome_unknown" };
    return result;
  } catch (_) { return { status: "outcome_unknown" }; }
}

module.exports = { executeRevocation };
