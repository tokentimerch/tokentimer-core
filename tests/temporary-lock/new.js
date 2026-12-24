"use strict";

/**
 * Cross-process file lock for DNS-01 hook invocations.
 *
 * Each `certops-dns-hook` run is a fresh process, so the in-memory mutex in
 * src/dns/index.js cannot serialize concurrent challenges on the same
 * zone+record. A killed hook cannot release its lock, and its process ID may
 * soon belong to another program. Each platform has its own way to tell:
 *
 * - Windows: the lock is the open file itself, opened without sharing. Windows
 *   refuses every other open until the holder closes the file or dies. A file
 *   that nobody holds open is free, whatever it contains and whatever its age.
 * - Elsewhere: the lock is an O_EXCL created file, which records the process ID
 *   and, on Linux, the start time of its holder. A waiter on the same host takes
 *   over as soon as that exact process is gone. When this cannot be established
 *   (another host or PID namespace, an incomplete lock file, no start time),
 *   only the stale-lock age applies.
 *
 * Lock files live under os.tmpdir()/certops-dns-locks/ and are keyed by a
 * sanitized `${provider}:${zone}:${recordName}` string. No credentials are
 * ever written into lock files.
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");

const DEFAULT_STALE_MS = 5 * 60 * 1000;
const DEFAULT_WAIT_TIMEOUT_MS = 2 * 60 * 1000;
const DEFAULT_POLL_MS = 50;
const IS_WINDOWS = process.platform === "win32";
/**
 * libuv's UV_FS_O_EXLOCK: open without sharing. Node.js passes it on but does not
 * document it. lockfile.test.js fails if it ever stops working.
 */
const WINDOWS_NO_SHARING = 0x10000000;
/** Consecutive Windows access refusals tolerated before reporting them. */
const MAX_TRANSIENT_REFUSALS = 100;

function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

/**
 * @param {string} key
 * @returns {string}
 */
function lockFilePathForKey(key) {
  const digest = crypto.createHash("sha256").update(key).digest("hex").slice(0, 32);
  const dir = path.join(os.tmpdir(), "certops-dns-locks");
  return path.join(dir, `${digest}.lock`);
}

/**
 * Host and PID namespace in which this process ID is meaningful. Containers
 * can share a temp directory, and even a hostname, but not their processes.
 * Null when it cannot be read: such a lock only ever expires by age.
 * @returns {string|null}
 */
function readProcessScope() {
  try {
    const namespace = process.platform === "linux" ? fs.readlinkSync("/proc/self/ns/pid") : "";
    return `${os.hostname()} ${namespace}`.trim();
  } catch {
    return null;
  }
}

/**
 * State and start time, in clock ticks since boot, of a Linux process. Unlike a
 * date, this start time does not move when the clock is adjusted.
 * @returns {{ state: string, start: string }|null} null when it cannot be read.
 */
function readLinuxProcess(pid) {
  try {
    // The /proc of another PID namespace describes other processes.
    if (fs.readlinkSync("/proc/self") !== String(process.pid)) return null;
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    // The command name comes first and may contain spaces and parentheses.
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    return /^\d+$/.test(fields[19]) ? { state: fields[0], start: fields[19] } : null;
  } catch {
    return null;
  }
}

/**
 * ESRCH proves that the recorded process is gone. Otherwise its ID is in use,
 * perhaps by another account (EPERM), and the holder is gone only if that
 * process started at another time or is a zombie, which runs nothing any more.
 */
function isHolderGone(record) {
  const scope = readProcessScope();
  if (scope === null || record?.scope !== scope) return false;
  if (!Number.isInteger(record.pid) || record.pid <= 0) return false;
  try {
    process.kill(record.pid, 0);
  } catch (err) {
    if (err?.code === "ESRCH") return true;
  }
  const current = readLinuxProcess(record.pid);
  if (current === null || typeof record.start !== "string") return false;
  return current.start !== record.start || current.state === "Z";
}

/**
 * Takes `file` for this process and records its holder.
 * @returns {number|null} open handle, or null when the file already exists or,
 *   on Windows, when another process holds it open.
 */
function createExclusive(file, details) {
  let handle;
  try {
    const { O_CREAT, O_TRUNC, O_WRONLY } = fs.constants;
    handle = fs.openSync(file, IS_WINDOWS ? O_CREAT | O_TRUNC | O_WRONLY | WINDOWS_NO_SHARING : "wx");
  } catch (err) {
    if (err?.code === (IS_WINDOWS ? "EBUSY" : "EEXIST")) return null;
    throw err;
  }
  try {
    fs.writeFileSync(handle, JSON.stringify({ pid: process.pid, start: readLinuxProcess(process.pid)?.start, scope: readProcessScope(), ...details }), "utf8");
  } catch (err) {
    fs.closeSync(handle);
    fs.rmSync(file, { force: true });
    throw err;
  }
  return handle;
}

/**
 * Reads one lock file through a single handle, so that its identity, holder
 * and age all describe the same file.
 * @returns {{ stat: import("node:fs").BigIntStats, content: string }|null}
 */
function readLock(file) {
  let handle;
  try {
    handle = fs.openSync(file, "r");
    return { stat: fs.fstatSync(handle, { bigint: true }), content: fs.readFileSync(handle, "utf8") };
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    // Unreadable: the holder is unknown, so only the age of the file counts.
    const stat = fs.statSync(file, { bigint: true, throwIfNoEntry: false });
    return stat ? { stat, content: "" } : null;
  } finally {
    if (handle !== undefined) fs.closeSync(handle);
  }
}

/** @returns {{ id: string, abandoned: boolean }|null} null when it is gone. */
function inspectLock(file, { staleMs, now }) {
  const lock = readLock(file);
  if (lock === null) return null;
  const { stat, content } = lock;
  let record = null;
  try {
    record = JSON.parse(content);
  } catch {
    // Created but not written yet, or its writer died in between.
  }
  return {
    id: crypto.createHash("sha256").update(`${stat.ino}:${stat.mtimeNs}:${content}`).digest("hex").slice(0, 16),
    abandoned: isHolderGone(record) || now() - Number(stat.mtimeNs / 1000000n) > staleMs,
  };
}

/**
 * Removes the abandoned lock `id`, never a newer one. Every waiter sees the
 * same abandoned lock at once, so checking it and then removing it by path
 * could remove the lock that a faster waiter has just taken. A waiter must
 * first create a claim named after that exact lock. Only the claim holder can
 * remove it, so it cannot change between the check and the removal.
 * @returns {boolean} true when this waiter removed it.
 */
function removeAbandonedLock(file, id, options) {
  const claim = `${file}.${id}`;
  const handle = createExclusive(claim);
  if (handle === null) {
    // Another waiter is removing it. Take over only if that waiter died too.
    const other = inspectLock(claim, options);
    if (other?.abandoned) removeAbandonedLock(claim, other.id, options);
    return false;
  }
  try {
    if (inspectLock(file, options)?.id !== id) return false;
    fs.unlinkSync(file);
    return true;
  } finally {
    fs.closeSync(handle);
    fs.rmSync(claim, { force: true });
  }
}

/**
 * Acquires an exclusive lock for `key`, runs `task`, then releases.
 * Retries until `waitTimeoutMs` if another process holds the lock.
 *
 * @template T
 * @param {string} key
 * @param {() => Promise<T>} task
 * @param {{
 *   lockDir?: string,
 *   staleMs?: number,
 *   waitTimeoutMs?: number,
 *   pollMs?: number,
 *   now?: () => number,
 *   sleep?: (ms: number) => Promise<void>,
 * }} [options]
 * @returns {Promise<T>}
 */
async function withFileLock(key, task, options = {}) {
  if (!isNonEmptyString(key)) {
    throw new Error("dns: withFileLock requires a non-empty key");
  }
  if (typeof task !== "function") {
    throw new Error("dns: withFileLock requires a task function");
  }

  const staleMs =
    Number.isInteger(options.staleMs) && options.staleMs > 0
      ? options.staleMs
      : DEFAULT_STALE_MS;
  const waitTimeoutMs =
    Number.isInteger(options.waitTimeoutMs) && options.waitTimeoutMs > 0
      ? options.waitTimeoutMs
      : DEFAULT_WAIT_TIMEOUT_MS;
  const pollMs =
    Number.isInteger(options.pollMs) && options.pollMs > 0
      ? options.pollMs
      : DEFAULT_POLL_MS;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const sleep =
    typeof options.sleep === "function"
      ? options.sleep
      : (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const lockPath = options.lockDir
    ? path.join(options.lockDir, `${crypto.createHash("sha256").update(key).digest("hex").slice(0, 32)}.lock`)
    : lockFilePathForKey(key);

  fs.mkdirSync(path.dirname(lockPath), { recursive: true });

  const startedAt = now();
  let handle = null;
  let refusals = 0;

  for (;;) {
    try {
      handle = createExclusive(lockPath, { acquiredAt: now(), key });
      if (handle !== null) break;

      // On Windows, the refusal alone proves that a live process holds the lock.
      if (!IS_WINDOWS) {
        const current = inspectLock(lockPath, { staleMs, now });
        // Released between our create and this read: retry at once.
        if (current === null) continue;
        if (current.abandoned && removeAbandonedLock(lockPath, current.id, { staleMs, now })) continue;
      }
      refusals = 0;
    } catch (err) {
      // Windows briefly refuses access to a file that is being deleted.
      if (!IS_WINDOWS || !["EPERM", "EACCES"].includes(err?.code)) throw err;
      refusals += 1;
      if (refusals > MAX_TRANSIENT_REFUSALS) throw err;
    }

    if (now() - startedAt >= waitTimeoutMs) {
      throw new Error(
        `dns: timed out after ${waitTimeoutMs} ms waiting for lock ${JSON.stringify(key)}`,
      );
    }
    await sleep(pollMs);
  }

  try {
    return await task();
  } finally {
    // After a very long task, another waiter may have replaced this lock.
    let owned = true;
    try {
      owned = fs.fstatSync(handle, { bigint: true }).ino === fs.statSync(lockPath, { bigint: true }).ino;
    } catch {
      // The removal below reports anything other than an absent lock.
    }
    try {
      fs.closeSync(handle);
    } catch {
      // ignore close errors; unlink is what matters
    }
    try {
      if (owned) fs.unlinkSync(lockPath);
    } catch (unlinkErr) {
      // On Windows, the next waiter may already hold this file, and a file
      // left behind blocks nobody.
      if (!IS_WINDOWS && unlinkErr?.code !== "ENOENT") {
        // Best-effort release; log rather than throw from a finally block,
        // which would otherwise replace/mask task()'s own thrown error
        // (or its return value) with this cleanup failure.
        process.stderr.write(
          `dns: failed to release lock ${JSON.stringify(key)} at ${lockPath}: ${unlinkErr.message}\n`,
        );
      }
    }
  }
}

module.exports = {
  withFileLock,
  lockFilePathForKey,
  DEFAULT_STALE_MS,
  DEFAULT_WAIT_TIMEOUT_MS,
  DEFAULT_POLL_MS,
};
