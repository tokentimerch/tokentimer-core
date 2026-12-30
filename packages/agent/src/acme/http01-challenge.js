"use strict";

/**
 * Runs one Certbot HTTP-01 order around a checked webroot (ADR-0020).
 *
 * Certbot creates and removes its own challenge files. This module covers what
 * Certbot cannot do for itself: keep two agent processes from overlapping, and
 * remove a challenge file that a killed run left in a public directory.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");

const { HTTP01_CODES, buildCertbotWebrootArgs, inspectWebroot } = require("./http01-webroot");

const LOCK_FILE_NAME = "http01-webroot.lock";
const DEFAULT_LOCK_WAIT_MS = 2 * 60 * 1000;
const LOCK_POLL_MS = 200;
// A lock is written right after it is created, and reclaiming one takes
// microseconds. Past this age, an unreadable record or a leftover reclaim
// marker belongs to a process that died in between.
const INTERRUPTED_WRITE_MS = 30 * 1000;

const TOKEN_NAME_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const THUMBPRINT_LENGTH = 43;
const MAX_ACCOUNT_KEY_BYTES = 32 * 1024;
const MAX_ACCOUNT_DEPTH = 8;

const heldNonces = new Set();

function readText(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8").trim();
  } catch (_err) {
    return null;
  }
}

/** Kernel start time of a process, which tells a live holder from a reused PID. */
function processStart(pid) {
  const stat = readText(`/proc/${pid}/stat`);
  return stat === null ? null : stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19] || null;
}

function bootId() {
  return readText("/proc/sys/kernel/random/boot_id");
}

function isHolderAlive(holder) {
  if (holder.boot !== bootId()) return false;
  if (holder.pid === process.pid && holder.start === processStart(process.pid)) {
    return heldNonces.has(holder.nonce);
  }
  try {
    process.kill(holder.pid, 0);
  } catch (err) {
    if (err.code === "ESRCH") return false;
  }
  return holder.start === processStart(holder.pid);
}

/** @returns {{ nonce: string, alive: boolean }|null} null when the lock is free */
function readLock(lockPath) {
  let stat;
  try {
    stat = fs.statSync(lockPath);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
  try {
    const holder = JSON.parse(readText(lockPath));
    if (Number.isInteger(holder.pid) && /^[a-f0-9]{32}$/.test(holder.nonce)) {
      return { nonce: holder.nonce, alive: isHolderAlive(holder) };
    }
  } catch (_err) {
    // Interrupted or in-progress write, decided by age below.
  }
  return { nonce: "unreadable", alive: Date.now() - stat.mtimeMs < INTERRUPTED_WRITE_MS };
}

/**
 * Removes a dead holder's lock. The marker is unique to that holder, so a slow
 * contender can never delete the lock a faster one has just acquired.
 */
function reclaimDeadLock(lockPath) {
  const holder = readLock(lockPath);
  if (!holder || holder.alive) return;
  const marker = `${lockPath}.reclaim-${holder.nonce}`;
  try {
    fs.closeSync(fs.openSync(marker, "wx", 0o600));
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
    const stat = fs.statSync(marker, { throwIfNoEntry: false });
    if (stat && Date.now() - stat.mtimeMs > INTERRUPTED_WRITE_MS) fs.rmSync(marker, { force: true });
    return;
  }
  try {
    const current = readLock(lockPath);
    if (current && !current.alive && current.nonce === holder.nonce) fs.rmSync(lockPath, { force: true });
  } finally {
    fs.rmSync(marker, { force: true });
  }
}

/**
 * @param {{ lockPath: string, signal?: AbortSignal|null, waitMs: number }} options
 * @returns {Promise<(() => void)|null>} release function, or null after waitMs
 */
async function acquireLock({ lockPath, signal, waitMs }) {
  const nonce = crypto.randomBytes(16).toString("hex");
  const deadline = Date.now() + waitMs;
  for (;;) {
    signal?.throwIfAborted();
    try {
      heldNonces.add(nonce);
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: process.pid, start: processStart(process.pid), boot: bootId(), nonce }),
        { flag: "wx", mode: 0o600 },
      );
      return () => {
        if (readLock(lockPath)?.nonce === nonce) fs.rmSync(lockPath, { force: true });
        heldNonces.delete(nonce);
      };
    } catch (err) {
      heldNonces.delete(nonce);
      if (err.code !== "EEXIST") throw err;
    }
    reclaimDeadLock(lockPath);
    if (Date.now() >= deadline) return null;
    await delay(LOCK_POLL_MS, undefined, signal ? { signal } : undefined);
  }
}

/** Opens a regular, single-link file without following a symbolic link. */
function readOwnedFile(filePath, maxBytes) {
  // O_NONBLOCK keeps a planted FIFO from blocking the agent.
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== process.geteuid() || stat.size > maxBytes) return null;
    return fs.readFileSync(fd, "utf8");
  } finally {
    fs.closeSync(fd);
  }
}

/** RFC 7638 thumbprint, computed from the public members only. */
function accountKeyThumbprint(jwk) {
  const members =
    jwk?.kty === "RSA"
      ? { e: jwk.e, kty: jwk.kty, n: jwk.n }
      : jwk?.kty === "EC"
        ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }
        : null;
  if (!members || Object.values(members).some((value) => typeof value !== "string" || !value)) return null;
  return crypto.createHash("sha256").update(JSON.stringify(members)).digest("base64url");
}

/** Thumbprints of the Certbot accounts kept in the agent's own state. */
function readAccountThumbprints(certbotConfigDir) {
  const thumbprints = new Set();
  const visit = (directory, depth) => {
    let entries;
    try {
      entries = fs.readdirSync(directory, { withFileTypes: true });
    } catch (_err) {
      return;
    }
    for (const entry of entries) {
      const entryPath = path.join(directory, entry.name);
      if (entry.isDirectory() && depth < MAX_ACCOUNT_DEPTH) visit(entryPath, depth + 1);
      if (!entry.isFile() || entry.name !== "private_key.json") continue;
      try {
        const thumbprint = accountKeyThumbprint(JSON.parse(readOwnedFile(entryPath, MAX_ACCOUNT_KEY_BYTES)));
        if (thumbprint) thumbprints.add(thumbprint);
      } catch (_err) {
        // An unreadable account cannot prove ownership of any challenge file.
      }
    }
  };
  visit(path.join(certbotConfigDir, "accounts"), 0);
  return thumbprints;
}

/**
 * Deletes challenge files bound to one of the agent's own ACME accounts. Files
 * from other ACME clients never match, whoever owns them.
 *
 * @returns {number} files removed
 */
function removeOwnChallengeFiles({ challengeDir, certbotConfigDir }) {
  let candidates;
  try {
    candidates = fs.readdirSync(challengeDir).filter((name) => TOKEN_NAME_PATTERN.test(name));
  } catch (_err) {
    return 0; // Cleanup must not replace the outcome of the order itself.
  }
  if (candidates.length === 0) return 0;
  const thumbprints = readAccountThumbprints(certbotConfigDir);
  let removed = 0;
  for (const token of candidates) {
    const filePath = path.join(challengeDir, token);
    try {
      const content = readOwnedFile(filePath, token.length + 1 + THUMBPRINT_LENGTH);
      if (content === null || !content.startsWith(`${token}.`)) continue;
      if (!thumbprints.has(content.slice(token.length + 1))) continue;
      fs.unlinkSync(filePath);
      removed += 1;
    } catch (_err) {
      // Another client may remove its own file while this directory is read.
    }
  }
  return removed;
}

/**
 * Checks the webroot, runs Certbot through `run`, then cleans up. Rejects if
 * `signal` aborts while another run holds the lock, or if `run` rejects.
 *
 * @param {object} options
 * @param {{ webrootPath: string, challengeDir: string }} options.webroot from authorizeHttp01
 * @param {string} options.certbotConfigDir `<stateDir>/acme/certbot/config`
 * @param {string[]} [options.protectedPaths] state, key and deploy directories
 * @param {AbortSignal|null} [options.signal] execution lease
 * @param {number} [options.lockWaitMs]
 * @param {(challengeArgs: string[]) => Promise<T>} run executes Certbot with the
 *   given challenge arguments and resolves once its process tree has exited
 * @returns {Promise<{ ok: true, value: T, removedChallengeFiles: number }
 *   | { ok: false, code: string, detail: string, rejectionReason?: string }>}
 * @template T
 */
async function withWebrootChallenge(
  { webroot, certbotConfigDir, protectedPaths = [], signal = null, lockWaitMs = DEFAULT_LOCK_WAIT_MS },
  run,
) {
  const lockDir = path.dirname(certbotConfigDir);
  let release;
  try {
    fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    release = await acquireLock({ lockPath: path.join(lockDir, LOCK_FILE_NAME), signal, waitMs: lockWaitMs });
  } catch (err) {
    // Only lock preparation proves Certbot never started. Preserve cancellation.
    if (signal?.aborted || !err.syscall) throw err;
    const code = HTTP01_CODES.STATE_LOCK_FAILED;
    return { ok: false, code, detail: `${code}: cannot lock the Certbot state directory. Check write access and free space` };
  }
  if (!release) {
    const code = HTTP01_CODES.CLIENT_BUSY;
    return { ok: false, code, detail: `${code}: another HTTP-01 run is active on this agent. Retry later` };
  }
  try {
    const inspection = inspectWebroot(webroot, { protectedPaths });
    if (!inspection.ok) return inspection;
    const sweep = () => removeOwnChallengeFiles({ challengeDir: webroot.challengeDir, certbotConfigDir });
    let removedChallengeFiles = sweep();
    let value;
    try {
      value = await run(buildCertbotWebrootArgs(webroot));
    } finally {
      removedChallengeFiles += sweep();
    }
    return { ok: true, value, removedChallengeFiles };
  } finally {
    release();
  }
}

module.exports = {
  LOCK_FILE_NAME,
  accountKeyThumbprint,
  removeOwnChallengeFiles,
  withWebrootChallenge,
};
