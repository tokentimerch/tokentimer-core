"use strict";

/**
 * Durable local outbox for job outcomes pending control-plane transmission.
 *
 * Separates real-world execution success/failure from reportResult /
 * reportEvidence network delivery (B8). After a job finishes, the exact
 * outcome (+ any buffered evidence bodies) is persisted under the agent's
 * state directory BEFORE any network call. Transmission then retries the
 * same persisted entry idempotently until the server acknowledges it; the
 * entry is cleared only after a successful POST. A restart drains
 * un-acknowledged entries before new claim polling resumes.
 *
 * Storage conventions match src/config: 0700 directory, 0600 files,
 * atomic write + rename. Entries are public result/evidence payloads only
 * (never private keys). Permission enforcement is delegated to the shared
 * src/platform module: POSIX chmod, or a real restricted ACL on win32
 * (inheritance removed, owner-plus-SYSTEM only, verified against a
 * trusted-owner allowlist), rather than a best-effort chmod that silently
 * did nothing on win32.
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { applyRestrictivePermissions } = require("../platform/index.js");
const { fsyncDirectorySync } = require("../platform/durability.js");

const OUTBOX_DIR_NAME = "outbox";
const DEAD_LETTER_DIR_NAME = "dead-letter";
const ENTRY_FILE_SUFFIX = ".json";
const ADCS_STORE_CORRELATION_SCOPE = "adcs-store";
const JOB_ATTEMPT_UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const MAX_ENTRY_BYTES = 512 * 1024;

// A transmission failure's real cause (transient network blip vs a
// permanent server-side rejection of this exact payload) is not reliably
// determinable from the HTTP status alone in general -- e.g. 409 covers
// both "retry the lease, it just changed owner" and "this result can
// never match, stop asking." Where a reliable signal DOES exist (a 4xx
// HTTP status surfaced on the thrown error, see defaultIsPermanentFailure
// below) it is used to quarantine immediately; otherwise a repeatedly-failing
// entry still backs off exponentially and, as a last resort, is
// quarantined once it has been retrying for MAX_TRANSIENT_RETRY_AGE_MS
// without ever getting a clear permanent/transient signal, so one
// poisoned entry cannot grow the outbox directory forever.
const RETRY_BACKOFF_BASE_MS = 15_000;
const RETRY_BACKOFF_MAX_MS = 30 * 60_000;
// +/-20% randomized jitter on every backoff so a fleet of agents that
// all started failing around the same time (e.g. a control-plane outage)
// does not synchronize into thundering-herd retry waves every interval.
const RETRY_JITTER_RATIO = 0.2;

// A transient (never classified permanent) failure keeps retrying with
// backoff for this long, measured from the entry's FIRST delivery
// attempt, before it is quarantined as a last resort. 48 hours is enough
// to ride out a multi-day outage while still bounding how long a
// truly-stuck entry can keep growing the outbox directory.
//
// The basis is deliberately firstAttemptAt and not createdAt: createdAt
// is when the job outcome was persisted, which can predate the first
// network attempt by arbitrarily long (an agent offline over a long
// weekend, a host powered down mid-maintenance). Aging from createdAt
// meant such an entry was quarantined on its very first failed attempt,
// having never actually retried at all -- the opposite of riding out an
// outage. For a trust job that is worse than losing an acknowledgement:
// the OS mutation already happened, so the control plane would be left
// permanently disagreeing with a host that really was changed.
const MAX_TRANSIENT_RETRY_AGE_MS = 48 * 60 * 60_000;

// Floor on real delivery attempts before the age ceiling above may fire,
// so no entry is ever quarantined without having genuinely been retried.
// Eight attempts is ~63 minutes of the backoff series (15s+30s+60s+...),
// i.e. long enough that the failure is not a single transient blip.
const MIN_ATTEMPTS_BEFORE_AGE_QUARANTINE = 8;

// Fallback quarantine ceiling for a transient failure whose age cannot
// be determined (firstAttemptAt fails to parse) or whose age basis sits
// in the future (host clock stepped backwards after the stamp, common on
// VMs without NTP at boot, which would otherwise make the elapsed check
// negative forever). Set far above what MAX_TRANSIENT_RETRY_AGE_MS worth
// of capped backoff would produce, so it only fires when the age check
// genuinely cannot run.
const FALLBACK_MAX_ATTEMPTS_BEFORE_QUARANTINE = 500;

// Retention limits so a permanently-stuck outbox cannot grow the
// directory (and therefore the cost of every future listOutboxEntries
// scan) without bound across the life of an agent installation. These
// are enforced by pruneStaleOutboxEntries, which is NOT called
// automatically from drainOutbox's hot path (see its doc comment).
const MAX_OUTBOX_ENTRIES = 5000;
const MAX_OUTBOX_AGE_MS = 7 * 24 * 60 * 60_000;

// Dead-letter has no automatic replay path, so entries are kept long
// enough for an operator to notice and investigate, then deleted
// outright (not quarantined again) so disk usage stays bounded.
const MAX_DEAD_LETTER_ENTRIES = 5000;
const MAX_DEAD_LETTER_AGE_MS = 30 * 24 * 60 * 60_000;

/**
 * @param {number} attempts number of prior failed transmission attempts
 * @returns {number} milliseconds to wait before the next attempt, with
 *   +/-20% jitter applied so retries across many agents do not
 *   synchronize into thundering-herd waves. Always a positive integer.
 */
function computeRetryBackoffMs(attempts) {
  const exponent = Math.max(0, Number.isFinite(attempts) ? attempts : 0);
  const base = Math.min(RETRY_BACKOFF_BASE_MS * 2 ** exponent, RETRY_BACKOFF_MAX_MS);
  const jitterFactor = 1 - RETRY_JITTER_RATIO + Math.random() * (2 * RETRY_JITTER_RATIO);
  return Math.max(1, Math.round(base * jitterFactor));
}

function fsyncParentDirectory(filePath) {
  // fsync on a directory is the durable part of an atomic rename on POSIX.
  // Windows cannot open a directory this way at all, so the fsync is
  // recorded as a durability limit (see src/platform/durability.js) rather
  // than being swallowed by an empty catch: the agent reports what it
  // could not guarantee instead of pretending it succeeded.
  fsyncDirectorySync(path.dirname(filePath));
}

function writeFileAtomically(filePath, contents, mode) {
  const temporaryPath = `${filePath}.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`;
  let fd;
  try {
    fd = fs.openSync(temporaryPath, "wx", mode);
    fs.writeFileSync(fd, contents, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temporaryPath, filePath);
    // POSIX re-asserts the mode; win32 gets a real restricted ACL. A
    // failure here is fatal: an unprotected outbox entry is not an
    // acceptable outcome of a successful write.
    applyRestrictivePermissions(filePath, { kind: "file", mode });
    fsyncParentDirectory(filePath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch (_err) {
        // Best effort close.
      }
    }
    try {
      fs.unlinkSync(temporaryPath);
    } catch (_err) {
      // May already be renamed or absent.
    }
    throw err;
  }
}

/**
 * @param {string} configDir
 * @returns {string}
 */
function resolveOutboxDir(configDir) {
  return path.join(configDir, OUTBOX_DIR_NAME);
}

/**
 * Ensures the outbox directory exists with restrictive permissions,
 * re-asserting them on every call. POSIX: 0700. win32: a real ACL with
 * inheritance removed, granting only the agent's own identity plus SYSTEM.
 * @param {string} outboxDir
 * @returns {string} outboxDir
 */
function ensureOutboxDir(outboxDir) {
  fs.mkdirSync(outboxDir, { recursive: true, mode: 0o700 });
  applyRestrictivePermissions(outboxDir, { kind: "directory", mode: 0o700 });
  return outboxDir;
}

function entryPath(outboxDir, id) {
  return path.join(outboxDir, `${id}${ENTRY_FILE_SUFFIX}`);
}

/**
 * @param {string} outboxDir
 * @returns {string}
 */
function resolveDeadLetterDir(outboxDir) {
  return path.join(outboxDir, DEAD_LETTER_DIR_NAME);
}

/**
 * Ensures the dead-letter subdirectory exists with the same restrictive
 * permissions treatment as the main outbox directory (0700 POSIX / a
 * real restricted ACL on win32), re-asserted on every call.
 * @param {string} deadLetterDir
 * @returns {string} deadLetterDir
 */
function ensureDeadLetterDir(deadLetterDir) {
  fs.mkdirSync(deadLetterDir, { recursive: true, mode: 0o700 });
  applyRestrictivePermissions(deadLetterDir, { kind: "directory", mode: 0o700 });
  return deadLetterDir;
}

function validateEntry(entry) {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    throw new Error("tokentimer-agent: outbox entry must be an object");
  }
  if (typeof entry.id !== "string" || entry.id.length === 0 || entry.id.length > 128) {
    throw new Error("tokentimer-agent: outbox entry.id must be a 1-128 char string");
  }
  if (!/^[A-Za-z0-9_.:-]+$/.test(entry.id)) {
    throw new Error("tokentimer-agent: outbox entry.id has an invalid format");
  }
  if (typeof entry.createdAt !== "string" || entry.createdAt.length === 0) {
    throw new Error("tokentimer-agent: outbox entry.createdAt is required");
  }
  if (entry.result === null || typeof entry.result !== "object" || Array.isArray(entry.result)) {
    throw new Error("tokentimer-agent: outbox entry.result must be an object");
  }
  if (!Array.isArray(entry.evidence)) {
    throw new Error("tokentimer-agent: outbox entry.evidence must be an array");
  }
  return entry;
}

function serializeEntry(entry) {
  const serialized = `${JSON.stringify(entry)}\n`;
  if (entry.outboxCorrelationScope !== ADCS_STORE_CORRELATION_SCOPE ||
      Buffer.byteLength(serialized, "utf8") <= MAX_ENTRY_BYTES) return serialized;
  // Qualification metadata must not reduce the existing result/evidence limit.
  delete entry.outboxCorrelationScope;
  return `${JSON.stringify(entry)}\n`;
}

/**
 * Persists an outcome+evidence entry BEFORE any network transmission.
 * @param {string} outboxDir
 * @param {{
 *   id?: string,
 *   createdAt?: string,
 *   result: object,
 *   evidence?: object[],
 *   outboxCorrelationScope?: "adcs-store",
 * }} partial
 * @returns {{ id: string, createdAt: string, result: object, evidence: object[] }}
 */
function enqueueOutboxEntry(outboxDir, partial) {
  ensureOutboxDir(outboxDir);
  const id =
    typeof partial.id === "string" && partial.id.length > 0
      ? partial.id
      : `outbox-${crypto.randomBytes(12).toString("hex")}`;
  const entry = validateEntry({
    id,
    createdAt: partial.createdAt || new Date().toISOString(),
    result: partial.result,
    evidence: Array.isArray(partial.evidence) ? partial.evidence : [],
    ...(partial.outboxCorrelationScope === ADCS_STORE_CORRELATION_SCOPE
      ? { outboxCorrelationScope: ADCS_STORE_CORRELATION_SCOPE }
      : {}),
  });
  const serialized = serializeEntry(entry);
  if (Buffer.byteLength(serialized, "utf8") > MAX_ENTRY_BYTES) {
    throw new Error(
      `tokentimer-agent: outbox entry exceeds ${MAX_ENTRY_BYTES} bytes`,
    );
  }
  writeFileAtomically(entryPath(outboxDir, entry.id), serialized, 0o600);
  return entry;
}

/**
 * The one full-directory read per listing. Factored into its own named
 * function (rather than an inline fs.readdirSync call) so callers/tests
 * can spy on this single choke point to confirm a drain pass performs
 * exactly one listing per directory instead of the readFileSync/JSON.parse
 * fan-out below, which happens once per entry regardless.
 * @param {string} dir
 * @returns {string[]} entry filenames, or [] if the directory is
 *   missing/unreadable
 */
function readEntryDirNames(dir) {
  if (!fs.existsSync(dir)) return [];
  try {
    return fs.readdirSync(dir);
  } catch (_err) {
    return [];
  }
}

/**
 * Reads and validates one entry file. Returns null for a missing file, a
 * symlink, a size outside the accepted range, or corrupt JSON; corrupt files
 * stay in place for operators.
 * @param {string} dir
 * @param {string} name
 * @returns {object|null}
 */
function readEntryFile(dir, name) {
  const filePath = path.join(dir, name);
  try {
    const stats = fs.lstatSync(filePath);
    if (stats.isSymbolicLink() || !stats.isFile()) return null;
    if (stats.size < 1 || stats.size > MAX_ENTRY_BYTES) return null;
    return validateEntry(JSON.parse(fs.readFileSync(filePath, "utf8")));
  } catch (_err) {
    return null;
  }
}

/**
 * Reads every entry file directly inside `dir` (non-recursive), one at a
 * time, and keeps only what `select` returns for it.
 * @param {string} dir
 * @param {(entry: object, name: string) => object} select
 * @returns {Array<object>} unsorted selections of the validated entries
 */
function readEntriesFromDir(dir, select) {
  const selected = [];
  for (const name of readEntryDirNames(dir)) {
    if (!name.endsWith(ENTRY_FILE_SUFFIX) || name.endsWith(".tmp")) continue;
    const entry = readEntryFile(dir, name);
    if (entry !== null) selected.push(select(entry, name));
  }
  return selected;
}

/**
 * Everything the drain and retention passes need to order, defer and expire
 * an entry, without its result or evidence. Both directories may hold
 * thousands of entries of up to MAX_ENTRY_BYTES, so a pass that kept whole
 * entries would exhaust the heap exactly when a long outage ends.
 * @param {object} entry
 * @param {string} name
 * @returns {object}
 */
function selectSchedule(entry, name) {
  const { id, createdAt, nextRetryAt, lastAttemptAt, quarantinedAt } = entry;
  return { name, id, createdAt, nextRetryAt, lastAttemptAt, quarantinedAt };
}

/**
 * @param {string} dir
 * @returns {Array<object>} entry schedules, oldest createdAt first
 */
function listEntrySchedules(dir) {
  return sortEntriesByCreatedAtThenId(readEntriesFromDir(dir, selectSchedule));
}

function sortEntriesByCreatedAtThenId(entries) {
  entries.sort((a, b) => {
    if (a.createdAt < b.createdAt) return -1;
    if (a.createdAt > b.createdAt) return 1;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  return entries;
}

/**
 * Lists every pending entry in the main outbox directory (NOT
 * dead-letter), payloads included. For inspection only: the agent's own
 * passes use listEntrySchedules, which does not hold payloads in memory.
 * @param {string} outboxDir
 * @returns {Array<{ id: string, createdAt: string, result: object, evidence: object[] }>}
 */
function listOutboxEntries(outboxDir) {
  return sortEntriesByCreatedAtThenId(readEntriesFromDir(outboxDir, (entry) => entry));
}

/**
 * Lists every quarantined (permanently-failed or attempt-exhausted)
 * entry, so operators/tests can inspect what drainOutbox gave up on.
 * Payloads included, like listOutboxEntries.
 * @param {string} outboxDir
 * @returns {Array<object>}
 */
function listDeadLetterEntries(outboxDir) {
  return sortEntriesByCreatedAtThenId(
    readEntriesFromDir(resolveDeadLetterDir(outboxDir), (entry) => entry),
  );
}

/**
 * Clears an entry only after the control plane acknowledged transmission.
 * @param {string} outboxDir
 * @param {string} id
 * @returns {boolean} true when a file was removed
 */
function acknowledgeOutboxEntry(outboxDir, id) {
  const filePath = entryPath(outboxDir, id);
  try {
    fs.unlinkSync(filePath);
    fsyncParentDirectory(filePath);
    return true;
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    throw err;
  }
}

/**
 * Moves a permanently-failing (or attempt-exhausted) entry file out of
 * the main outbox directory into outbox/dead-letter/, atomically (a
 * single rename, never copy+delete) so a crash mid-quarantine cannot
 * duplicate or lose the entry. Callers must persist any final
 * diagnostic fields (attempts/lastErrorMessage/lastAttemptAt) onto the
 * entry file BEFORE calling this -- rename preserves file content
 * verbatim, it does not merge anything in.
 *
 * Stamps `quarantinedAt` onto the entry (best effort, via a rewrite of
 * the source file before the rename) so pruneDeadLetterEntries ages
 * this entry from the moment it actually entered dead-letter rather
 * than from its original `createdAt`. Without this, an entry whose
 * job outcome predates the dead-letter retention window (e.g. an
 * agent that was offline for longer than MAX_DEAD_LETTER_AGE_MS) would
 * already look "aged out" the instant it lands in dead-letter, and the
 * very next prune pass -- which can run in the same tick, since the
 * poll loop starts immediately -- would delete it before an operator
 * had any chance to inspect it.
 * @param {string} outboxDir
 * @param {string} id
 * @param {number} [nowMs]
 * @returns {boolean} true when a file was moved
 */
function quarantineOutboxEntry(outboxDir, id, nowMs = Date.now()) {
  const deadLetterDir = ensureDeadLetterDir(resolveDeadLetterDir(outboxDir));
  const source = entryPath(outboxDir, id);
  const destination = entryPath(deadLetterDir, id);
  try {
    const raw = fs.readFileSync(source, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      const stamped = { ...parsed, quarantinedAt: new Date(nowMs).toISOString() };
      const serialized = serializeEntry(stamped);
      if (Buffer.byteLength(serialized, "utf8") <= MAX_ENTRY_BYTES) {
        writeFileAtomically(source, serialized, 0o600);
      }
    }
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    // Corrupt/unreadable/oversized entry: fall through and still move
    // whatever is on disk rather than leaving it stuck in the main
    // outbox directory forever over a stamping failure.
  }
  try {
    fs.renameSync(source, destination);
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    throw err;
  }
  // Re-assert restrictive permissions and fsync both parent directories
  // (source, to durably record the removal; destination, to durably
  // record the arrival) for the same reasons writeFileAtomically does.
  applyRestrictivePermissions(destination, { kind: "file", mode: 0o600 });
  fsyncParentDirectory(destination);
  fsyncParentDirectory(source);
  return true;
}

/**
 * Transmits one persisted entry: evidence bodies first (in order), then
 * the terminal result. Safe to retry: the same payloads are re-sent.
 *
 * @param {object} entry
 * @param {{ reportEvidence: Function, reportResult: Function }} client
 * @param {{ onTransmissionStart?: (facts: object) => void }} [options]
 * @returns {Promise<void>}
 */
async function transmitOutboxEntry(entry, client, options) {
  const validated = validateEntry(entry);
  const transportOptions = [];
  if (validated.outboxCorrelationScope === ADCS_STORE_CORRELATION_SCOPE && validated.evidence.length > 0) {
    try {
      const outboxPassId = crypto.randomBytes(16).toString("hex");
      transportOptions.push(Object.freeze({ outboxPassId }));
      const { jobId, attemptId } = validated.result;
      const onTransmissionStart = options?.onTransmissionStart;
      if (typeof onTransmissionStart === "function" &&
          [jobId, attemptId].every(id => typeof id === "string" && JOB_ATTEMPT_UUID.test(id))) {
        Promise.resolve(onTransmissionStart({ jobId, attemptId, outboxPassId })).catch(() => {});
      }
    } catch {
      // An unavailable diagnostic ID or sink must not block delivery.
    }
  }
  for (const evidenceBody of validated.evidence) {
    await client.reportEvidence(evidenceBody, ...transportOptions);
  }
  await client.reportResult(validated.result, ...transportOptions);
}

/**
 * True once an entry's backoff window has elapsed (or it has never
 * failed before, i.e. no nextRetryAt yet) and it is due for another
 * transmission attempt.
 * @param {object} entry
 * @param {number} nowMs
 * @returns {boolean}
 */
function isDueForRetry(entry, nowMs) {
  if (typeof entry.nextRetryAt !== "string") return true;
  const dueAtMs = Date.parse(entry.nextRetryAt);
  return !Number.isFinite(dueAtMs) || dueAtMs <= nowMs;
}

/**
 * Persists updated backoff bookkeeping (attempts/nextRetryAt/last error)
 * on a failed entry in place, so the next drain -- on this process or
 * after a restart -- knows to wait rather than retry immediately.
 * Best-effort: if the rewrite itself fails, the entry is simply retried
 * every tick again (as it always was), never lost.
 * @param {string} outboxDir
 * @param {object} entry
 * @param {Error} err
 * @param {number} nowMs
 * @returns {object} the updated entry (attempts already incremented),
 *   regardless of whether the on-disk rewrite itself succeeded
 */
function recordTransmissionFailure(outboxDir, entry, err, nowMs) {
  const priorAttempts = Number.isFinite(entry.attempts) && entry.attempts >= 0 ? entry.attempts : 0;
  const attempts = priorAttempts + 1;
  const updated = {
    ...entry,
    attempts,
    // Stamped once, on the first recorded failure, and never moved
    // afterwards: this is the basis the transient-retry ceiling ages
    // from, so it must not slide forward with each retry.
    firstAttemptAt: entry.firstAttemptAt || new Date(nowMs).toISOString(),
    lastAttemptAt: new Date(nowMs).toISOString(),
    lastErrorMessage: err && typeof err.message === "string" ? err.message.slice(0, 500) : "unknown error",
    nextRetryAt: new Date(nowMs + computeRetryBackoffMs(priorAttempts)).toISOString(),
  };
  const serialized = serializeEntry(updated);
  if (Buffer.byteLength(serialized, "utf8") > MAX_ENTRY_BYTES) return updated;
  try {
    writeFileAtomically(entryPath(outboxDir, entry.id), serialized, 0o600);
  } catch (_err) {
    // Best effort; see doc comment above.
  }
  return updated;
}

/**
 * True once a transient (never classified permanent) failure has both
 * been attempted at least MIN_ATTEMPTS_BEFORE_AGE_QUARANTINE times AND
 * been retrying for at least MAX_TRANSIENT_RETRY_AGE_MS since its first
 * recorded attempt (entry.firstAttemptAt). Falls back to
 * FALLBACK_MAX_ATTEMPTS_BEFORE_QUARANTINE attempts when firstAttemptAt
 * cannot be parsed or resolves into the future (backwards clock step),
 * so neither a corrupted nor a skewed timestamp can make an entry
 * un-quarantinable forever.
 * @param {object} entry
 * @param {number} nowMs
 * @returns {boolean}
 */
function hasExceededTransientRetryWindow(entry, nowMs) {
  const attempts = Number.isFinite(entry.attempts) && entry.attempts >= 0 ? entry.attempts : 0;
  if (attempts >= FALLBACK_MAX_ATTEMPTS_BEFORE_QUARANTINE) return true;
  if (attempts < MIN_ATTEMPTS_BEFORE_AGE_QUARANTINE) return false;
  // recordTransmissionFailure always stamps firstAttemptAt before this
  // runs, so an unparseable value here means a hand-edited or corrupted
  // entry; fall through to the attempt ceiling above rather than
  // treating it as instantly aged out.
  const firstAttemptAtMs = Date.parse(entry.firstAttemptAt);
  if (!Number.isFinite(firstAttemptAtMs)) return false;
  return nowMs - firstAttemptAtMs >= MAX_TRANSIENT_RETRY_AGE_MS;
}

/**
 * Default permanent-vs-transient classifier for a transmission failure.
 *
 * Heuristic: looks for a numeric HTTP-style status on the thrown error
 * (`err.statusCode`, then `err.status`, then `err.code`, in that order --
 * AgentProtocolError from packages/agent/src/protocol sets `.status` on
 * every HTTP_ERROR-coded failure, e.g. `reportResult failed with HTTP
 * ${status}`). Any 4xx status is treated as permanent EXCEPT:
 *   - 408 (request timeout) and 429 (rate limited): both are transport-
 *     layer signals to slow down and retry, not a rejection of this
 *     entry's content.
 *   - 401/403: this codebase's agent credential is re-read fresh from
 *     disk on every single request, including every retry
 *     (`getCredential: () => readCredential(configDir)` in
 *     packages/agent/src/index.js, invoked via resolveCredential() at
 *     the top of every reportResult/reportEvidence call). There is no
 *     in-process layer that intercepts a 401/403 before it reaches the
 *     outbox, but an out-of-band credential fix (re-registration,
 *     rotated credential file written by an operator or another agent
 *     process) is picked up automatically by the very next drain of
 *     this SAME entry with zero outbox-level changes needed. That
 *     makes 401/403 "recoverable via re-auth elsewhere" in the sense
 *     that matters here: quarantining on the agent's own credential
 *     being temporarily wrong would permanently lose a result that a
 *     credential fix could still deliver, so retry-with-backoff (like
 *     408/429) is the safer default.
 *
 * Limits: a network error (no response at all, e.g.
 * AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR) carries no status and always
 * falls through as transient, which is correct. A non-AgentProtocolError
 * thrown by a custom client (no statusCode/status/code at all) also
 * falls through as transient -- this heuristic can only ever say "yes,
 * definitely permanent," never "yes, definitely transient." Callers with
 * a more precise signal (e.g. a server-provided error code in the
 * response body) should pass their own `isPermanent` in drainOutbox's
 * options instead of relying on this default.
 *
 * @param {Error} err
 * @returns {boolean}
 */
function defaultIsPermanentFailure(err) {
  const statusCandidate = err?.statusCode ?? err?.status ?? err?.code;
  const statusCode = Number(statusCandidate);
  if (!Number.isInteger(statusCode) || statusCode < 400 || statusCode > 499) return false;
  if (statusCode === 401 || statusCode === 403 || statusCode === 408 || statusCode === 429) return false;
  return true;
}

/**
 * Attempts to deliver every pending outbox entry that is currently due
 * for retry, in a single pass over one listEntrySchedules call (never a
 * second full-directory scan, including for `remaining`; see the
 * in-memory bookkeeping below). Each payload is read again just before it
 * is sent, so at most one is in memory however long the backlog is.
 *
 * On transmission failure the entry is left on disk with its backoff
 * bumped (never silently discarded) UNLESS the failure is classified
 * permanent (via `isPermanent`, default defaultIsPermanentFailure) or the
 * entry has been retrying, still unclassified, for at least
 * MAX_TRANSIENT_RETRY_AGE_MS since it was first enqueued, in which case
 * it is moved to outbox/dead-letter/ instead: a payload the server will
 * never accept, or that has already ridden out a multi-day outage,
 * gains nothing from being rescanned on every future poll tick forever.
 * Later entries are still attempted so one stuck job never blocks
 * unrelated acknowledgements.
 *
 * @param {string} outboxDir
 * @param {{ reportEvidence: Function, reportResult: Function }} client
 * @param {{
 *   onError?: (err: Error, entry: object) => void,
 *   onTransmissionStart?: (facts: object) => void,
 *   now?: () => number,
 *   isPermanent?: (err: Error, updatedEntry: object) => boolean,
 * }} [options]
 * @returns {Promise<{ transmitted: number, deferred: number, quarantined: number, remaining: number }>}
 */
async function drainOutbox(
  outboxDir,
  client,
  { onError, onTransmissionStart, now = () => Date.now(), isPermanent = defaultIsPermanentFailure } = {},
) {
  const pending = listEntrySchedules(outboxDir);
  const nowMs = now();
  let transmitted = 0;
  let deferred = 0;
  let quarantined = 0;
  // Every entry in `pending` starts out counted as remaining; a
  // successful transmission or a quarantine removes it from the main
  // outbox directory, so both decrement this in-memory count instead of
  // re-listing the directory to find out what is left.
  let remaining = pending.length;

  for (const schedule of pending) {
    if (!isDueForRetry(schedule, nowMs)) {
      deferred += 1;
      continue;
    }
    const entry = readEntryFile(outboxDir, schedule.name);
    if (entry === null) {
      // Removed or damaged since the listing. A damaged file stays on disk
      // for the retention pass, like any other unreadable entry.
      remaining -= 1;
      continue;
    }
    try {
      await transmitOutboxEntry(entry, client, { onTransmissionStart });
      acknowledgeOutboxEntry(outboxDir, entry.id);
      transmitted += 1;
      remaining -= 1;
    } catch (err) {
      const updated = recordTransmissionFailure(outboxDir, entry, err, nowMs);
      if (typeof onError === "function") onError(err, entry);
      let permanent = false;
      try {
        permanent = isPermanent(err, updated) === true;
      } catch (_classifierErr) {
        // A broken classifier must never crash the drain; fall back to
        // the normal backoff-and-retry path for this entry.
        permanent = false;
      }
      if (permanent || hasExceededTransientRetryWindow(updated, nowMs)) {
        if (quarantineOutboxEntry(outboxDir, entry.id, nowMs)) {
          quarantined += 1;
          remaining -= 1;
        }
      }
    }
  }
  return { transmitted, deferred, quarantined, remaining };
}

/**
 * Deletes one dead-letter entry outright. Unlike quarantineOutboxEntry
 * (a rename that preserves the payload), this is the terminal step for
 * data that has already been given up on and inspected/aged out; there
 * is no further stage to move it to.
 * @param {string} outboxDir
 * @param {string} id
 * @returns {boolean} true when a file was removed
 */
function deleteDeadLetterEntry(outboxDir, id) {
  const filePath = entryPath(resolveDeadLetterDir(outboxDir), id);
  try {
    fs.unlinkSync(filePath);
    fsyncParentDirectory(filePath);
    return true;
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    throw err;
  }
}

/**
 * Resolves the timestamp a dead-letter entry's retention age is
 * measured from. `entry.createdAt` is when the underlying job outcome
 * was first persisted, which predates quarantine -- sometimes by more
 * than the retention window itself (e.g. an agent offline for over
 * MAX_DEAD_LETTER_AGE_MS, whose very first post-restart transmission
 * attempt exceeds the transient-retry ceiling and is quarantined
 * immediately). Using createdAt as the age basis would make such an
 * entry look already-expired the instant it lands in dead-letter, so
 * the next prune pass -- which can run in the same tick, since the
 * poll loop starts immediately -- would delete it before an operator
 * had any chance to inspect it.
 *
 * Priority: `quarantinedAt` (stamped by quarantineOutboxEntry, present
 * on everything quarantined by this build) > `lastAttemptAt` (the most
 * recent transmission attempt, a close proxy for quarantine time on
 * entries dead-lettered before this fix shipped) > the dead-letter
 * file's own mtime (rename preserves it, so it still reflects the last
 * time the entry's content was written -- close to quarantine time for
 * entries that had at least one recorded attempt) > `createdAt` as a
 * final fallback for legacy entries with none of the above.
 * @param {string} filePath absolute path to the entry inside dead-letter/
 * @param {object} entry
 * @returns {number} epoch ms, or NaN if nothing usable was found
 */
function resolveDeadLetterAgeBasisMs(filePath, entry) {
  const quarantinedAtMs = Date.parse(entry.quarantinedAt);
  if (Number.isFinite(quarantinedAtMs)) return quarantinedAtMs;
  const lastAttemptAtMs = Date.parse(entry.lastAttemptAt);
  if (Number.isFinite(lastAttemptAtMs)) return lastAttemptAtMs;
  try {
    const mtimeMs = fs.statSync(filePath).mtimeMs;
    if (Number.isFinite(mtimeMs)) return mtimeMs;
  } catch (_err) {
    // Fall through to createdAt.
  }
  return Date.parse(entry.createdAt);
}

/**
 * Deletes dead-letter entries past their retention window: anything
 * older than maxAgeMs, plus -- if the directory has grown past
 * maxEntries -- the oldest entries beyond that cap. Unlike
 * pruneStaleOutboxEntries, this deletes outright rather than
 * quarantining again, since dead-letter is already the terminal stage.
 * @param {string} outboxDir
 * @param {number} nowMs
 * @param {{ maxEntries?: number, maxAgeMs?: number }} [options] test-only
 *   overrides for MAX_DEAD_LETTER_ENTRIES/MAX_DEAD_LETTER_AGE_MS
 * @returns {{ deleted: number }}
 */
function pruneDeadLetterEntries(
  outboxDir,
  nowMs,
  { maxEntries = MAX_DEAD_LETTER_ENTRIES, maxAgeMs = MAX_DEAD_LETTER_AGE_MS } = {},
) {
  const deadLetterDir = resolveDeadLetterDir(outboxDir);
  const entries = listEntrySchedules(deadLetterDir); // oldest first, by createdAt
  const withAgeBasis = entries.map((entry) => ({
    entry,
    ageBasisMs: resolveDeadLetterAgeBasisMs(entryPath(deadLetterDir, entry.id), entry),
  }));
  const idsToDelete = new Set();
  for (const { entry, ageBasisMs } of withAgeBasis) {
    const isAgedOut = Number.isFinite(ageBasisMs) && nowMs - ageBasisMs > maxAgeMs;
    if (isAgedOut) idsToDelete.add(entry.id);
  }
  // Count-overflow victims must be chosen by the same quarantine-age
  // basis, not by createdAt position: an old job outcome quarantined
  // just now would otherwise sort first (by createdAt) and be evicted
  // ahead of entries that have genuinely been sitting in dead-letter
  // longer. Entries with no parseable age basis at all (NaN) sort
  // last, i.e. are treated as the newest/least eligible for eviction,
  // since there is no signal they have overstayed anything.
  const overflowCount = Math.max(0, withAgeBasis.length - maxEntries);
  if (overflowCount > 0) {
    const byAgeAscending = [...withAgeBasis].sort((a, b) => {
      const aValid = Number.isFinite(a.ageBasisMs);
      const bValid = Number.isFinite(b.ageBasisMs);
      if (aValid && bValid) return a.ageBasisMs - b.ageBasisMs;
      if (aValid) return -1;
      if (bValid) return 1;
      return a.entry.id < b.entry.id ? -1 : a.entry.id > b.entry.id ? 1 : 0;
    });
    for (let i = 0; i < overflowCount; i += 1) {
      idsToDelete.add(byAgeAscending[i].entry.id);
    }
  }
  let deleted = 0;
  for (const id of idsToDelete) {
    if (deleteDeadLetterEntry(outboxDir, id)) deleted += 1;
  }
  return { deleted };
}

/**
 * Quarantines (never deletes outright) main-outbox entries that are past
 * their useful retention window: anything older than MAX_OUTBOX_AGE_MS,
 * plus -- if the directory has grown past MAX_OUTBOX_ENTRIES -- the
 * oldest entries beyond that cap, oldest-first, until the cap is
 * satisfied. Reuses the same dead-letter mechanism as permanent-failure
 * quarantine (step 1) rather than unlinking: this is a retention policy
 * for stuck/abandoned data, not a claim that the data is worthless, and
 * an operator should still be able to inspect it via
 * listDeadLetterEntries.
 *
 * Every entry still in the main outbox directory has, by definition,
 * never successfully transmitted (a successful transmission removes the
 * file via acknowledgeOutboxEntry), so no extra "never transmitted"
 * check is needed beyond "still present in the listing".
 *
 * NOT called from drainOutbox directly (which would reintroduce an
 * extra full-directory scan on every drain tick). Instead, the runtime
 * poll loop (packages/agent/src/index.js) calls this alongside
 * pruneDeadLetterEntries, gated by shouldRunPrunePass so the scan only
 * runs on a slow, rate-limited cadence.
 *
 * @param {string} outboxDir
 * @param {number} nowMs
 * @returns {{ quarantined: number }}
 */
function pruneStaleOutboxEntries(outboxDir, nowMs) {
  const entries = listEntrySchedules(outboxDir); // ascending by createdAt, oldest first
  const overflowCount = Math.max(0, entries.length - MAX_OUTBOX_ENTRIES);
  const idsToQuarantine = new Set();
  entries.forEach((entry, index) => {
    // A createdAt in the future (host clock stepped back after enqueue) never
    // satisfies the age check, so such an entry is reclaimed only by the
    // count-overflow path below. Retention stays bounded either way.
    const createdAtMs = Date.parse(entry.createdAt);
    const isAgedOut = Number.isFinite(createdAtMs) && nowMs - createdAtMs > MAX_OUTBOX_AGE_MS;
    const isCountOverflow = index < overflowCount;
    if (isAgedOut || isCountOverflow) idsToQuarantine.add(entry.id);
  });
  let quarantined = 0;
  for (const id of idsToQuarantine) {
    if (quarantineOutboxEntry(outboxDir, id, nowMs)) quarantined += 1;
  }
  // Entries too corrupt to parse are invisible to the listing above, so
  // the count/age policy above can never reach them; they would sit in
  // the directory being re-read on every drain forever. Age them off
  // their own mtime instead, which is the only signal such a file has.
  const readableIds = new Set(entries.map((entry) => entry.id));
  quarantined += quarantineUnreadableEntries(outboxDir, readableIds, nowMs);
  return { quarantined };
}

/**
 * Quarantines files in the main outbox that readEntriesFromDir skips
 * (unparseable JSON, failed schema validation, or a size outside the
 * accepted range), once they are older than MAX_OUTBOX_AGE_MS by mtime.
 * Without this, "one poisoned entry cannot grow the outbox directory
 * forever" would be false for exactly the entries most likely to be
 * poisoned: the attempt-count and createdAt ceilings both require a
 * readable entry object to evaluate.
 * @param {string} outboxDir
 * @param {Set<string>} readableIds ids the current pass could read
 * @param {number} nowMs
 * @returns {number} count quarantined
 */
function quarantineUnreadableEntries(outboxDir, readableIds, nowMs) {
  let quarantined = 0;
  for (const name of readEntryDirNames(outboxDir)) {
    if (!name.endsWith(ENTRY_FILE_SUFFIX) || name.endsWith(".tmp")) continue;
    const id = name.slice(0, -ENTRY_FILE_SUFFIX.length);
    if (!id || readableIds.has(id)) continue;
    let stats;
    try {
      stats = fs.lstatSync(path.join(outboxDir, name));
    } catch (_err) {
      continue;
    }
    if (stats.isSymbolicLink() || !stats.isFile()) continue;
    const basisMs = Math.min(stats.mtimeMs, nowMs);
    if (nowMs - basisMs <= MAX_OUTBOX_AGE_MS) continue;
    if (quarantineOutboxEntry(outboxDir, id, nowMs)) quarantined += 1;
  }
  return quarantined;
}

// In-memory-only rate limiter for shouldRunPrunePass. Not persisted
// across restarts: a process restart allows one immediate prune pass,
// which is an acceptable one-time cost against the alternative of
// wiring file-based state into every agent installation for this.
const PRUNE_MIN_INTERVAL_MS = 60 * 60_000;
// Shorter interval applied after a pass throws, so a transient failure
// (a briefly locked entry file) is retried in minutes rather than
// suppressed for a full hour, without letting a persistently failing
// pass turn into a full-directory scan on every poll tick.
const PRUNE_RETRY_AFTER_FAILURE_MS = 5 * 60_000;
let lastPruneRunAtMs = -Infinity;

/**
 * Opt-in rate limiter for callers that want to invoke
 * pruneStaleOutboxEntries opportunistically (e.g. from the same poll
 * loop that calls drainOutbox) without paying its full-scan cost on
 * every tick. Returns true (and records `nowMs` as the last run) at
 * most once per PRUNE_MIN_INTERVAL_MS.
 *
 * Stamps before the pass runs, not after, so a throwing pass cannot
 * become a hot scan loop. Callers that catch a failure should call
 * notePrunePassFailed to shorten the wait before the next attempt.
 * @param {number} nowMs
 * @returns {boolean}
 */
function shouldRunPrunePass(nowMs) {
  if (nowMs - lastPruneRunAtMs < PRUNE_MIN_INTERVAL_MS) return false;
  lastPruneRunAtMs = nowMs;
  return true;
}

/**
 * Rewinds the prune throttle after a failed pass so the next attempt is
 * allowed after PRUNE_RETRY_AFTER_FAILURE_MS instead of the full
 * PRUNE_MIN_INTERVAL_MS.
 * @param {number} nowMs
 */
function notePrunePassFailed(nowMs) {
  lastPruneRunAtMs = nowMs - (PRUNE_MIN_INTERVAL_MS - PRUNE_RETRY_AFTER_FAILURE_MS);
}

/**
 * Creates a protocol-client shim that buffers reportEvidence calls instead
 * of sending them, so step evidence can be persisted with the terminal
 * result in one outbox entry.
 *
 * @returns {{
 *   reportEvidence: (body: object) => Promise<void>,
 *   takeEvidence: () => object[],
 * }}
 */
function createEvidenceBuffer() {
  const buffered = [];
  return {
    reportEvidence(body) {
      buffered.push(body);
      return Promise.resolve();
    },
    takeEvidence() {
      return buffered.splice(0, buffered.length);
    },
  };
}

module.exports = {
  OUTBOX_DIR_NAME,
  DEAD_LETTER_DIR_NAME,
  MAX_TRANSIENT_RETRY_AGE_MS,
  MIN_ATTEMPTS_BEFORE_AGE_QUARANTINE,
  FALLBACK_MAX_ATTEMPTS_BEFORE_QUARANTINE,
  MAX_OUTBOX_ENTRIES,
  MAX_OUTBOX_AGE_MS,
  MAX_DEAD_LETTER_ENTRIES,
  MAX_DEAD_LETTER_AGE_MS,
  resolveOutboxDir,
  resolveDeadLetterDir,
  ensureOutboxDir,
  ensureDeadLetterDir,
  enqueueOutboxEntry,
  listOutboxEntries,
  listDeadLetterEntries,
  acknowledgeOutboxEntry,
  quarantineOutboxEntry,
  deleteDeadLetterEntry,
  transmitOutboxEntry,
  drainOutbox,
  pruneStaleOutboxEntries,
  pruneDeadLetterEntries,
  shouldRunPrunePass,
  notePrunePassFailed,
  createEvidenceBuffer,
  computeRetryBackoffMs,
  isDueForRetry,
  defaultIsPermanentFailure,
};
