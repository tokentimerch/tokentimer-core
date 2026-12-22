"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { X509Certificate, createHash } = require("node:crypto");

function resolveAccount({ job, mappings, stateDir, policyEngine }) {
  const tuple = job.certbotAccount;
  if (!tuple) return null;
  if (process.platform !== "linux" || job.action !== "renew" || (job.issuerKind || "acme") !== "acme" || (job.acmeKind || "certbot") !== "certbot" || job.keyMode === "os-store-managed" || !tuple || Object.keys(tuple).sort().join(",") !== "accountId,accountUri,directoryUrl" || !/^[a-f0-9]{32}$/.test(tuple.accountId || "") || tuple.directoryUrl !== job.caEndpoint || !Array.isArray(mappings) || mappings.length > 100) throw new Error("certbot account policy unavailable");
  const url = new URL(tuple.directoryUrl);
  if (url.protocol !== "https:" || url.username || url.password || url.hash || policyEngine.checkCaEndpoint(tuple.directoryUrl)?.allowed !== true) throw new Error("certbot account policy unavailable");
  const candidates = mappings.filter((m) => m && m.workspaceId === job.workspaceId && m.agentId === job.agentId && m.accountId === tuple.accountId && m.accountUri === tuple.accountUri && m.directoryUrl === tuple.directoryUrl && m.approvedOrigin === url.origin);
  // One account may serve several registrations, each with its own mapping.
  if (new Set(candidates.map((m) => m.accountDirectory)).size !== 1) throw new Error("certbot account policy unavailable");
  const dir = candidates[0].accountDirectory;
  const root = path.join(stateDir, "acme", "certbot", "config", "accounts");
  if (!path.isAbsolute(dir) || path.basename(dir) !== tuple.accountId || !path.relative(root, dir) || path.relative(root, dir).startsWith(`..${path.sep}`) || path.isAbsolute(path.relative(root, dir))) throw new Error("certbot account policy unavailable");
  let current = stateDir;
  for (const part of path.relative(stateDir, dir).split(path.sep)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.geteuid() || (stat.mode & 0o022)) throw new Error("certbot account policy unavailable");
  }
  const registration = readRegistration(dir);
  if (registration.uri !== tuple.accountUri) throw new Error("certbot account policy unavailable");
  return { ...tuple, accountDirectory: dir };
}

// The account that the protected local configuration maps to the renewed
// registration, or null: a renewal continues without account evidence.
function mappedAccount({ job, mappings, stateDir, policyEngine, onUnusable = () => {} }) {
  if (job.certbotAccountEvidence !== true || !Array.isArray(mappings)) return null;
  const mapped = mappings.filter((m) => m && m.workspaceId === job.workspaceId && m.agentId === job.agentId && m.registrationId === job.certificateId && m.directoryUrl === job.caEndpoint);
  if (mapped.length === 0) return null;
  if (mapped.length > 1) { onUnusable(); return null; }
  const { accountId, accountUri, directoryUrl } = mapped[0];
  try {
    return resolveAccount({ job: { ...job, certbotAccount: { accountId, accountUri, directoryUrl } }, mappings: mapped, stateDir, policyEngine });
  } catch (_) { onUnusable(); return null; }
}

function readRegistration(dir) {
    const file = path.join(dir, "regr.json");
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.uid !== process.geteuid() || (stat.mode & 0o022) || stat.nlink !== 1 || stat.size > 65536) throw new Error("unsafe registration");
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    let registration;
    try { const opened = fs.fstatSync(fd); if (opened.ino !== stat.ino || opened.dev !== stat.dev) throw new Error("changed registration"); registration = JSON.parse(fs.readFileSync(fd, "utf8")); } finally { fs.closeSync(fd); }
    return registration;
}

function receiptFor({ account, certificatePem, operationId }) {
  try {
    if (!account || !/^[A-Za-z0-9_.:-]{1,128}$/.test(operationId || "")) return null;
    const registration = readRegistration(account.accountDirectory);
    if (registration.uri !== account.accountUri) return null;
    const blocks = certificatePem.match(/-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g);
    if (!blocks || blocks.length < 2) return null;
    const leaf = new X509Certificate(blocks[0]), issuer = new X509Certificate(blocks[1]);
    if (!leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) return null;
    const digest = (cert) => createHash("sha256").update(cert.raw).digest("hex");
    return { operationId, accountId: account.accountId, accountUri: account.accountUri, directoryUrl: account.directoryUrl, certificatePem: leaf.toString(), certificateSha256: digest(leaf), issuerPem: issuer.toString(), issuerSha256: digest(issuer) };
  } catch (_) { return null; }
}
module.exports = { mappedAccount, resolveAccount, receiptFor };
