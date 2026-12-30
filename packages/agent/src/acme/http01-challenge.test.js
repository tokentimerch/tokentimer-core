"use strict";

const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { afterEach, describe, it } = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");

const {
  LOCK_FILE_NAME,
  accountKeyThumbprint,
  removeOwnChallengeFiles,
  withWebrootChallenge,
} = require("./http01-challenge");
const { HTTP01_CODES } = require("./http01-webroot");

const LINUX_SKIP = process.platform === "linux" ? false : "requires Linux files and processes";

const roots = [];

afterEach(() => {
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

function createHost() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "http01-challenge-")));
  roots.push(root);
  const webrootPath = path.join(root, "html");
  const challengeDir = path.join(webrootPath, ".well-known", "acme-challenge");
  const certbotConfigDir = path.join(root, "state", "acme", "certbot", "config");
  fs.mkdirSync(challengeDir, { recursive: true });
  fs.mkdirSync(certbotConfigDir, { recursive: true });
  const lockPath = path.join(path.dirname(certbotConfigDir), LOCK_FILE_NAME);
  return { root, webroot: { webrootPath, challengeDir }, challengeDir, certbotConfigDir, lockPath };
}

/** Writes an account the way Certbot stores one and returns its thumbprint. */
function addAccount(certbotConfigDir) {
  const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = privateKey.export({ format: "jwk" });
  const directory = path.join(certbotConfigDir, "accounts", "ca.example", "directory", "0123456789abcdef0123456789abcdef");
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, "private_key.json"), JSON.stringify(jwk), { mode: 0o400 });
  return accountKeyThumbprint(jwk);
}

function newToken() {
  return crypto.randomBytes(32).toString("base64url");
}

function writeChallenge(challengeDir, thumbprint, token = newToken()) {
  const filePath = path.join(challengeDir, token);
  fs.writeFileSync(filePath, `${token}.${thumbprint}`);
  return filePath;
}

describe("ACME account thumbprint", () => {
  it("matches the RFC 7638 example and ignores private members", () => {
    const n =
      "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs" +
      "tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
    assert.equal(accountKeyThumbprint({ kty: "RSA", n, e: "AQAB", d: "private" }), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
  });

  it("refuses incomplete or unknown keys", () => {
    for (const jwk of [null, {}, { kty: "oct", k: "x" }, { kty: "RSA", n: "x" }, { kty: "EC", crv: "P-256", x: "x" }]) {
      assert.equal(accountKeyThumbprint(jwk), null);
    }
  });
});

// skip-reason: platform - challenge files and process liveness are Linux-only.
describe("challenge file cleanup on a POSIX host", { skip: LINUX_SKIP }, () => {
  it("removes only files bound to the agent's own ACME account", () => {
    const { root, challengeDir, certbotConfigDir } = createHost();
    const own = addAccount(certbotConfigDir);
    const orphan = writeChallenge(challengeDir, own);
    const otherClient = writeChallenge(challengeDir, crypto.randomBytes(32).toString("base64url"));
    const mismatched = path.join(challengeDir, newToken());
    fs.writeFileSync(mismatched, `${newToken()}.${own}`);
    const trailing = writeChallenge(challengeDir, `${own}\nextra`);
    const page = path.join(challengeDir, "index.html");
    fs.writeFileSync(page, "site content");

    const outside = writeChallenge(root, own);
    const symlink = path.join(challengeDir, path.basename(outside));
    fs.symlinkSync(outside, symlink);
    const linkedOutside = writeChallenge(root, own);
    const hardlink = path.join(challengeDir, path.basename(linkedOutside));
    fs.linkSync(linkedOutside, hardlink);
    fs.mkdirSync(path.join(challengeDir, newToken()));
    childProcess.execFileSync("mkfifo", [path.join(challengeDir, newToken())]);

    assert.equal(removeOwnChallengeFiles({ challengeDir, certbotConfigDir }), 1);
    assert.equal(fs.existsSync(orphan), false);
    for (const kept of [otherClient, mismatched, trailing, page, outside, symlink, linkedOutside, hardlink]) {
      assert.equal(fs.existsSync(kept), true, kept);
    }
  });

  it("removes nothing when no account proves ownership", () => {
    const { challengeDir, certbotConfigDir } = createHost();
    writeChallenge(challengeDir, crypto.randomBytes(32).toString("base64url"));
    assert.equal(removeOwnChallengeFiles({ challengeDir, certbotConfigDir }), 0);
  });
});

// skip-reason: platform - challenge files and process liveness are Linux-only.
describe("one HTTP-01 run on a POSIX host", { skip: LINUX_SKIP }, () => {
  it("passes the webroot arguments and cleans before and after Certbot", async () => {
    const { webroot, challengeDir, certbotConfigDir, lockPath } = createHost();
    const own = addAccount(certbotConfigDir);
    const previous = writeChallenge(challengeDir, own);
    const result = await withWebrootChallenge({ webroot, certbotConfigDir }, (args) => {
      assert.deepEqual(args.slice(-2), ["--webroot-path", webroot.webrootPath]);
      assert.equal(fs.existsSync(previous), false);
      assert.equal(fs.existsSync(lockPath), true);
      writeChallenge(challengeDir, own);
      return "issued";
    });
    assert.deepEqual(result, { ok: true, value: "issued", removedChallengeFiles: 2 });
    assert.deepEqual(fs.readdirSync(challengeDir), []);
    assert.equal(fs.existsSync(lockPath), false);
  });

  it("cleans up and releases the lock when the run throws", async () => {
    const { webroot, challengeDir, certbotConfigDir, lockPath } = createHost();
    const own = addAccount(certbotConfigDir);
    await assert.rejects(
      withWebrootChallenge({ webroot, certbotConfigDir }, () => {
        writeChallenge(challengeDir, own);
        throw new Error("runner failed");
      }),
      /runner failed/,
    );
    assert.deepEqual(fs.readdirSync(challengeDir), []);
    assert.equal(fs.existsSync(lockPath), false);
  });

  it("never starts Certbot when the webroot check fails", async () => {
    const { webroot, challengeDir, certbotConfigDir, lockPath } = createHost();
    fs.rmdirSync(challengeDir);
    let started = false;
    const result = await withWebrootChallenge({ webroot, certbotConfigDir }, () => {
      started = true;
    });
    assert.equal(result.code, HTTP01_CODES.WEBROOT_MISSING);
    assert.equal(started, false);
    assert.equal(fs.existsSync(lockPath), false);
  });

  // skip-reason: platform - root bypasses the directory permissions under test.
  it("reports an unwritable lock before Certbot starts under POSIX permissions", { skip: process.getuid?.() === 0 }, async () => {
    const host = createHost();
    const directory = path.dirname(host.certbotConfigDir);
    fs.chmodSync(directory, 0o500);
    try {
      const result = await withWebrootChallenge(host, () => assert.fail("unexpected Certbot run"));
      assert.equal(result.code, HTTP01_CODES.STATE_LOCK_FAILED);
    } finally {
      fs.chmodSync(directory, 0o700);
    }
  });

  it("preserves an aborted execution lease", async () => {
    const reason = new Error("lease expired");
    const host = { ...createHost(), signal: AbortSignal.abort(reason) };
    await assert.rejects(withWebrootChallenge(host, () => assert.fail("unexpected Certbot run")), reason);
  });

  it("runs simultaneous attempts one after the other", async () => {
    const { webroot, certbotConfigDir } = createHost();
    let active = 0;
    let peak = 0;
    const attempts = await Promise.all(
      Array.from({ length: 4 }, () =>
        withWebrootChallenge({ webroot, certbotConfigDir }, async () => {
          active += 1;
          peak = Math.max(peak, active);
          await delay(20);
          active -= 1;
        }),
      ),
    );
    assert.equal(peak, 1);
    assert.ok(attempts.every((attempt) => attempt.ok));
  });

  it("reports busy while another live process holds the lock", async () => {
    const { webroot, certbotConfigDir, lockPath } = createHost();
    const script = `
      const { withWebrootChallenge } = require(${JSON.stringify(require.resolve("./http01-challenge"))});
      withWebrootChallenge(JSON.parse(process.argv[1]), () => {
        process.stdout.write("held");
        return new Promise(() => setInterval(() => {}, 1000));
      });`;
    const holder = childProcess.spawn(process.execPath, ["-e", script, JSON.stringify({ webroot, certbotConfigDir })], {
      stdio: ["ignore", "pipe", "inherit"],
    });
    try {
      await new Promise((resolve, reject) => {
        holder.stdout.once("data", resolve);
        holder.once("exit", () => reject(new Error("lock holder exited early")));
      });
      const busy = await withWebrootChallenge({ webroot, certbotConfigDir, lockWaitMs: 50 }, () => assert.fail("overlap"));
      assert.equal(busy.code, HTTP01_CODES.CLIENT_BUSY);

      const cancelled = withWebrootChallenge({ webroot, certbotConfigDir, signal: AbortSignal.timeout(50) }, () => assert.fail("overlap"));
      await assert.rejects(cancelled);
    } finally {
      holder.removeAllListeners("exit");
      const exited = new Promise((resolve) => holder.once("exit", resolve));
      holder.kill("SIGKILL");
      await exited;
    }

    // The killed holder left its lock behind. The next run recovers it at once.
    assert.equal(fs.existsSync(lockPath), true);
    const startedAt = Date.now();
    const recovered = await withWebrootChallenge({ webroot, certbotConfigDir }, () => "recovered");
    assert.equal(recovered.value, "recovered");
    assert.ok(Date.now() - startedAt < 2000);
    assert.deepEqual(fs.readdirSync(path.dirname(lockPath)), ["config"]);
  });

  it("recovers a lock whose PID now belongs to another process", async () => {
    const { webroot, certbotConfigDir, lockPath } = createHost();
    const boot = fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    for (const holder of [
      { pid: process.ppid, start: "1", boot, nonce: "a".repeat(32) },
      { pid: process.pid, start: "1", boot, nonce: "b".repeat(32) },
      { pid: process.ppid, start: null, boot: "previous-boot", nonce: "c".repeat(32) },
    ]) {
      fs.writeFileSync(lockPath, JSON.stringify(holder));
      const result = await withWebrootChallenge({ webroot, certbotConfigDir, lockWaitMs: 1000 }, () => "recovered");
      assert.equal(result.value, "recovered");
    }
  });

  it("waits for a lock that is still being written, then recovers an old one", async () => {
    const { webroot, certbotConfigDir, lockPath } = createHost();
    fs.writeFileSync(lockPath, "");
    const busy = await withWebrootChallenge({ webroot, certbotConfigDir, lockWaitMs: 50 }, () => assert.fail("overlap"));
    assert.equal(busy.code, HTTP01_CODES.CLIENT_BUSY);
    const old = new Date(Date.now() - 60 * 1000);
    fs.utimesSync(lockPath, old, old);
    const result = await withWebrootChallenge({ webroot, certbotConfigDir, lockWaitMs: 1000 }, () => "recovered");
    assert.equal(result.value, "recovered");
  });
});
