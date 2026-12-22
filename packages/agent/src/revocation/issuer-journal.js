"use strict";

// A permanent, per-leaf send fence. A live file is always a fence: it must
// never be removed or read as permission to send. Only a file created by this
// run may be archived, and only after proof that nothing was sent or that the CA
// refused the request.
const fs = require("node:fs");
const path = require("node:path");
const { createHash, X509Certificate } = require("node:crypto");

const SAFE_JOB_ID = /^[A-Za-z0-9_-]{1,128}$/;
const ARCHIVE_OUTCOMES = { "not-sent": "refused", "ca-rejected": "ca_rejected" };

function syncDirectory(dir) {
  const fd = fs.openSync(dir, "r");
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function privateOwner(stat) {
  return typeof process.geteuid === "function" && stat.uid === process.geteuid() && (stat.mode & 0o077) === 0;
}

// Only a definite absence counts as "no file"; any other error fails closed.
function exists(file) {
  try { fs.lstatSync(file); return true; } catch (error) { return !(error.code === "ENOENT" || error.code === "ENOTDIR"); }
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
  if (!SAFE_JOB_ID.test(result.jobId)) throw new Error("Invalid jobId");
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

// Observe the certificate from the signed request, never from the stored file.
async function statusOnly(target, assertClaim, checkStatus) {
  try { await assertClaim(); } catch (_) { return { status: "status_only" }; }
  try {
    return { status: "status_only", observation: await checkStatus(target) };
  } catch (_) { return { status: "outcome_unknown" }; }
}

// Move a file created by this run to its archive name. A failed rename leaves
// the live file in place, which keeps the fence closed.
function archive(dir, file, target, kind) {
  const to = path.join(dir, `${target.certificateSha256}.${target.jobId}.${kind}.json`);
  try {
    if (exists(to)) return false;
    fs.renameSync(file, to);
    syncDirectory(dir);
    return true;
  } catch (_) { return false; }
}

function archivedOutcome(dir, target) {
  let names;
  try { names = fs.readdirSync(dir); } catch (error) { if (error.code === "ENOENT" || error.code === "ENOTDIR") return null; throw error; }
  for (const [kind, outcome] of Object.entries(ARCHIVE_OUTCOMES)) {
    if (names.includes(`${target.certificateSha256}.${target.jobId}.${kind}.json`)) return outcome;
  }
  return null;
}

/** A callback must throw on a lost claim; `send` must enforce outbound policy. */
async function executeRevocation({ stateDir, identity, assertClaim, send, checkStatus, verifyDirectory = () => {} }) {
  if (typeof assertClaim !== "function" || typeof send !== "function" || typeof checkStatus !== "function" || typeof verifyDirectory !== "function") throw new Error("Missing callbacks");
  let target;
  try {
    target = snapshot(identity);
    const root = fs.lstatSync(stateDir);
    if (!path.isAbsolute(stateDir) || !root.isDirectory() || root.isSymbolicLink() || !privateOwner(root)) throw new Error("Unsafe state directory");
  } catch (_) { return { status: "refused", detail: "journal unavailable" }; }
  const dir = path.join(stateDir, "issuer-revocation-journal");
  const file = path.join(dir, `${target.certificateSha256}.json`);
  let live;
  try {
    live = exists(file);
    if (!live) {
      const info = fs.lstatSync(dir);
      live = !info.isDirectory() || info.isSymbolicLink() || !privateOwner(info);
    }
  } catch (error) {
    live = !(error.code === "ENOENT" || error.code === "ENOTDIR");
  }
  if (live) return statusOnly(target, assertClaim, checkStatus);
  let archived;
  try { archived = archivedOutcome(dir, target); } catch (_) { return statusOnly(target, assertClaim, checkStatus); }
  if (archived) return { status: archived };
  try { verifyDirectory(); } catch (_) { return { status: "refused", detail: "account directory unavailable" }; }
  try { await assertClaim(); } catch (_) { return { status: "refused", detail: "claim unavailable" }; }
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if (error.code !== "EEXIST") return { status: "refused", detail: "claim or journal unavailable" };
  }
  let created = false;
  try {
    syncDirectory(stateDir);
    const info = fs.lstatSync(dir);
    if (!info.isDirectory() || info.isSymbolicLink() || !privateOwner(info)) throw new Error("Unsafe journal directory");
    let fd;
    try {
      fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
    } catch (error) {
      if (error.code === "EEXIST") return statusOnly(target, assertClaim, checkStatus);
      throw error;
    }
    created = true;
    try {
      fs.writeFileSync(fd, JSON.stringify(target));
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    syncDirectory(dir);
    await assertClaim();
  } catch (_) {
    if (!created) return { status: "refused", detail: "journal unavailable" };
    return archive(dir, file, target, "not-sent") ? { status: "refused", detail: "claim lost or write failed before send" } : { status: "outcome_unknown" };
  }
  let result;
  try {
    result = await send(target);
  } catch (_) { return { status: "outcome_unknown" }; }
  const status = result?.status;
  if (status === "pre_send_failure" || status === "ca_rejected") {
    const kind = status === "pre_send_failure" ? "not-sent" : "ca-rejected";
    return archive(dir, file, target, kind) ? { status } : { status: "outcome_unknown" };
  }
  if (status === "outcome_unknown" || status === "ca_accepted") return { status };
  return { status: "outcome_unknown" };
}

module.exports = { executeRevocation };
