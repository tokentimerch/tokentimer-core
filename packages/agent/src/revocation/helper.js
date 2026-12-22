"use strict";

const path = require("node:path");
const { spawn } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const { parseDiagnostics } = require("./diagnostics");

const MAX_INPUT = 2 * 1024 * 1024;
const MAX_OUTPUT = 64 * 1024;
const VERDICTS = new Set(["good", "revoked", "issuer_revoked", "unknown"]);
const CHAIN_STATES = new Set(["valid", "invalid", "unknown"]);

function resolveHelperPath({ packageRoot = path.resolve(__dirname, "../.."), platform = process.platform, arch = process.arch } = {}) {
  const target = { x64: "amd64", arm64: "arm64" }[arch];
  if (!target || !["win32", "linux"].includes(platform)) return null;
  const suffix = platform === "win32" ? ".exe" : "";
  const os = platform === "win32" ? "windows" : "linux";
  return path.join(packageRoot, "bin", `tokentimer-observed-revocation-${os}-${target}${suffix}`);
}

// Input/output contain public certificate material only. Fail closed on a
// missing executable, timeout, malformed output or an identity mismatch.
function checkObservedCertificate({ helperPath = resolveHelperPath(), certificatePem, fingerprintSha256, roots, intermediates = [], systemRoots = [], systemIntermediates = [], deniedFingerprints = [], allowedOrigins = [], spawnImpl = spawn, timeoutMs = 65000 } = {}) {
  const unknown = () => ({ verdict: "unknown", chainStatus: "unknown", detail: "verification unavailable", reason: "verification_failed" });
  if (!helperPath || !Array.isArray(roots) || !Array.isArray(systemRoots) || roots.length + systemRoots.length === 0 || !Array.isArray(intermediates) || !Array.isArray(systemIntermediates) || !Array.isArray(deniedFingerprints) || deniedFingerprints.length > 4096 || deniedFingerprints.some(value => typeof value !== "string" || !/^[a-f0-9]{40}$/.test(value)) || !Array.isArray(allowedOrigins) || allowedOrigins.some((value) => typeof value !== "string")) return Promise.resolve(unknown());
  try {
    const cert = new X509Certificate(certificatePem);
    if (cert.fingerprint256.replace(/:/g, "").toLowerCase() !== fingerprintSha256) return Promise.resolve(unknown());
    certificatePem = cert.toString();
    for (const certPem of [...roots, ...intermediates, ...systemRoots, ...systemIntermediates]) {
      if (typeof certPem !== "string" || !/^-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(certPem)) return Promise.resolve(unknown());
      new X509Certificate(certPem);
    }
  } catch (_) { return Promise.resolve(unknown()); }
  const input = JSON.stringify({ leaf: certificatePem, roots, intermediates, systemRoots, systemIntermediates, deniedFingerprints, allowedOrigins });
  if (Buffer.byteLength(input) > MAX_INPUT) return Promise.resolve({ ...unknown(), reason: "trust_limits_exceeded" });
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) return Promise.resolve(unknown());
  return runHelper({ helperPath, input, spawnImpl, timeoutMs }).then((result) => {
    if (!result) return unknown();
    try {
      if (!VERDICTS.has(result.verdict) || !CHAIN_STATES.has(result.chainStatus) || !Number.isFinite(Date.parse(result.checkedAt))) return unknown();
      if (result.verdict !== "unknown" && (!Number.isFinite(Date.parse(result.validUntil)) || Date.parse(result.validUntil) <= Date.parse(result.checkedAt) || result.chainStatus !== "valid")) return unknown();
      const issuerFingerprint = result.revokedIssuerFingerprintSha256;
      if (issuerFingerprint !== undefined && (result.verdict !== "issuer_revoked" || typeof issuerFingerprint !== "string" || !/^[a-f0-9]{64}$/.test(issuerFingerprint) || ![...intermediates, ...systemIntermediates].some((value) => new X509Certificate(value).fingerprint256.replace(/:/g, "").toLowerCase() === issuerFingerprint))) return unknown();
      const { reason, ...addresses } = parseDiagnostics(result);
      return { verdict: result.verdict, chainStatus: result.chainStatus, checkedAt: result.checkedAt, validUntil: result.validUntil || null, detail: typeof result.detail === "string" ? result.detail.slice(0, 256) : null, ...(issuerFingerprint ? { revokedIssuerFingerprintSha256: issuerFingerprint } : {}),
        ...(result.verdict === "unknown" && reason ? { reason } : {}), ...addresses };
    } catch (_) { return unknown(); }
  });
}

// Resolves with the parsed response, or null for any launch, timeout, size,
// exit or format failure. Callers treat null as an unknown result.
function runHelper({ helperPath, input, spawnImpl, timeoutMs }) {
  return new Promise((resolve) => {
    let child, finished = false, output = "", size = 0;
    const finish = (result) => { if (finished) return; finished = true; clearTimeout(timer); resolve(result); };
    const timer = setTimeout(() => { child?.kill(); finish(null); }, timeoutMs);
    try { child = spawnImpl(helperPath, [], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true, shell: false }); }
    catch (_) { finish(null); return; }
    child.on("error", () => finish(null));
    child.stdin.on("error", () => {});
    child.stdout.on("data", (chunk) => { size += chunk.length; if (size > MAX_OUTPUT) { child.kill(); finish(null); return; } output += chunk.toString("utf8"); });
    child.on("close", (code) => {
      if (code !== 0) return finish(null);
      try { const result = JSON.parse(output); finish(result && typeof result === "object" ? result : null); } catch (_) { finish(null); }
    });
    child.stdin.end(input);
  });
}

// Lists the addresses a certificate advertises while monitoring is disabled or
// has no approved origin. The helper's inspect mode has no network path, and
// this returns no verdict. Failure only means that no address is reported.
async function inspectObservedCertificate({ helperPath = resolveHelperPath(), certificatePem, fingerprintSha256, intermediates = [], systemIntermediates = [], allowedOrigins = [], spawnImpl = spawn, timeoutMs = 10000 } = {}) {
  try {
    if (!helperPath) return null;
    const cert = new X509Certificate(certificatePem);
    if (cert.fingerprint256.replace(/:/g, "").toLowerCase() !== fingerprintSha256) return null;
    const input = JSON.stringify({ mode: "inspect", leaf: cert.toString(), intermediates, systemIntermediates, allowedOrigins });
    if (Buffer.byteLength(input) > MAX_INPUT) return null;
    const { reason: _reason, ...addresses } = parseDiagnostics(await runHelper({ helperPath, input, spawnImpl, timeoutMs }));
    return addresses;
  } catch (_) { return null; }
}

module.exports = { resolveHelperPath, checkObservedCertificate, inspectObservedCertificate };
