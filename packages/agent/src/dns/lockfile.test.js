"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { once } = require("node:events");
const { spawn } = require("node:child_process");

const { withFileLock } = require("./lockfile.js");

const KEY = "provider:example.test:_acme-challenge.www.example.test";
const LOCK_NAME = `${crypto.createHash("sha256").update(KEY).digest("hex").slice(0, 32)}.lock`;
const FAST = { pollMs: 5, waitTimeoutMs: 20_000 };
// Long enough to fail a takeover that wrongly waits, short enough to test.
const HELD = { pollMs: 5, waitTimeoutMs: 300 };

function createLockDir(t) {
  const lockDir = fs.mkdtempSync(path.join(os.tmpdir(), "certops-lock-"));
  t.after(() => fs.rmSync(lockDir, { recursive: true, force: true }));
  return { lockDir, lockPath: path.join(lockDir, LOCK_NAME) };
}

/** Runs `source` in a separate Node.js process with withFileLock in scope. */
function startProcess(source, ...args) {
  const program = `const fs=require("node:fs"),path=require("node:path");const {withFileLock}=require(process.argv[1]);const KEY=${JSON.stringify(KEY)};(async()=>{${source}})().catch(error=>{console.error(error);process.exitCode=1;});`;
  const child = spawn(process.execPath, ["-e", program, path.join(__dirname, "lockfile.js"), ...args], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
  return { child, closed: once(child, "close").then(([code, signal]) => ({ code, signal, stderr })) };
}

/** Leaves the lock of a real process that was killed while holding it. */
async function abandonLock(lockDir) {
  const holder = startProcess(
    "await withFileLock(KEY,()=>{console.log('held');return new Promise(()=>setInterval(()=>{},1000));},{lockDir:process.argv[2]});",
    lockDir,
  );
  await Promise.race([once(holder.child.stdout, "data"), holder.closed]);
  holder.child.kill("SIGKILL");
  await holder.closed;
  return JSON.parse(fs.readFileSync(path.join(lockDir, LOCK_NAME), "utf8"));
}

test("the lock of a killed process is taken over without waiting for its expiry", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const record = await abandonLock(lockDir);
  assert.ok(Number.isInteger(record.pid) && record.scope.startsWith(os.hostname()));

  assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST }), "ran");
  assert.equal(fs.existsSync(lockPath), false);
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

test("processes waiting for the same abandoned lock never run together", async (t) => {
  const { lockDir } = createLockDir(t);
  await abandonLock(lockDir);
  const journal = path.join(lockDir, "journal"), go = path.join(lockDir, "go");
  // Each process finally exits without releasing its lock, so that the others
  // compete again for a newly abandoned one.
  const rounds = 5;
  const workers = Array.from({ length: 12 }, () => startProcess(
    `const [,,lockDir,journal,go,rounds]=process.argv;
     const run=async(finish)=>withFileLock(KEY,async()=>{
       fs.appendFileSync(journal,"enter "+process.pid+"\\n");await new Promise(r=>setTimeout(r,2));
       fs.appendFileSync(journal,"leave "+process.pid+"\\n");finish?.();
     },{lockDir,pollMs:1,waitTimeoutMs:60000});
     while(!fs.existsSync(go))await new Promise(r=>setTimeout(r,2));
     for(let round=1;round<Number(rounds);round++)await run();
     await run(()=>process.exit(0));`,
    lockDir, journal, go, String(rounds),
  ));
  await new Promise((resolve) => setTimeout(resolve, 500));
  fs.writeFileSync(go, "");
  for (const { code, stderr } of await Promise.all(workers.map((worker) => worker.closed))) {
    assert.equal(code, 0, stderr);
  }
  const steps = fs.readFileSync(journal, "utf8").trim().split("\n");
  assert.equal(steps.length, workers.length * rounds * 2);
  for (let index = 0; index < steps.length; index += 2) {
    assert.equal(steps[index].startsWith("enter "), true, "Two tasks ran at the same time");
    assert.equal(steps[index + 1], steps[index].replace("enter", "leave"), "Two tasks ran at the same time");
  }
});

test("a waiter never removes the lock that a faster waiter has just taken", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const abandoned = await abandonLock(lockDir);
  const live = JSON.stringify({ ...abandoned, pid: process.pid });
  // The faster waiter replaces the lock after this one has judged it
  // abandoned, just before this one claims the right to remove it.
  const original = fs.openSync;
  let replaced = false;
  t.after(() => { fs.openSync = original; });
  fs.openSync = (file, flags, ...rest) => {
    if (!replaced && flags === "wx" && String(file).startsWith(`${lockPath}.`)) {
      replaced = true;
      fs.unlinkSync(lockPath);
      fs.writeFileSync(lockPath, live);
    }
    return original(file, flags, ...rest);
  };

  await assert.rejects(withFileLock(KEY, async () => "ran", { lockDir, ...HELD }), /timed out after 300 ms/);
  assert.equal(replaced, true);
  assert.equal(fs.readFileSync(lockPath, "utf8"), live);
  assert.deepEqual(fs.readdirSync(lockDir), [LOCK_NAME]);
});

test("an expired holder releasing during removal lets the waiter retry immediately", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid }));
  const expired = new Date(Date.now() - 60_000);
  fs.utimesSync(lockPath, expired, expired);
  const unlink = fs.unlinkSync;
  let released = false;
  t.mock.method(fs, "unlinkSync", (file) => {
    if (file === lockPath && !released) {
      released = true;
      unlink(file); // The holder releases just before the waiter's unlink.
    }
    return unlink(file);
  });

  const options = { lockDir, ...FAST, staleMs: 1000, sleep: () => assert.fail("unnecessary wait") };
  assert.equal(await withFileLock(KEY, () => "ran", options), "ran");
  assert.equal(released, true);
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

test("a failed stale lock removal reports the disk error and drops its claim", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  fs.writeFileSync(lockPath, "abandoned");
  const expired = new Date(Date.now() - 60_000);
  fs.utimesSync(lockPath, expired, expired);
  const unlink = fs.unlinkSync;
  let attempts = 0;
  t.mock.method(fs, "unlinkSync", file => {
    if (file === lockPath && attempts++ === 0) {
      throw Object.assign(new Error("disk error"), { code: "EIO" });
    }
    return unlink(file);
  });
  await assert.rejects(withFileLock(KEY, () => "ran", { lockDir, staleMs: 1000 }), { code: "EIO" });
  assert.equal(attempts, 1);
  assert.deepEqual(fs.readdirSync(lockDir), [LOCK_NAME]);
});

test("release and takeover cannot both remove the same expired lock", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const unlink = fs.unlinkSync;
  let waiting;
  let entered = false;
  let finish;
  const hold = new Promise(resolve => { finish = resolve; });
  t.mock.method(fs, "unlinkSync", file => {
    if (file === lockPath && !waiting) {
      // Start a waiter between the holder's last ownership check and unlink.
      waiting = true;
      waiting = withFileLock(KEY, () => {
        entered = true;
        return hold;
      }, { lockDir, ...FAST, staleMs: 1000 });
    }
    return unlink(file);
  });
  try {
    await withFileLock(KEY, () => {
      const expired = new Date(Date.now() - 60_000);
      fs.utimesSync(lockPath, expired, expired);
    }, { lockDir, ...FAST });
    assert.ok(waiting);
    assert.equal(entered, false);
  } finally {
    finish();
    await waiting;
  }
  assert.equal(entered, true);
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

test("only transient Windows access refusals are retried, at most 100 times", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  t.after(() => Object.defineProperty(process, "platform", platform));
  const open = fs.openSync;
  let attempts, refusals, code;
  t.mock.method(fs, "openSync", (file, flags, ...args) => {
    if (file === lockPath && flags === "wx" && ++attempts <= refusals) {
      throw Object.assign(new Error("simulated refusal"), { code });
    }
    return open(file, flags, ...args);
  });
  for (const [osName, error, count, retries, succeeds] of [
    ["win32", "EPERM", 100, 100, true],
    ["win32", "EACCES", 1, 1, true],
    ["win32", "EBUSY", 1, 1, true],
    ["win32", "EPERM", 101, 100, false],
    ["win32", "EIO", 1, 0, false],
    ["linux", "EPERM", 1, 0, false],
  ]) {
    Object.defineProperty(process, "platform", { ...platform, value: osName });
    attempts = 0;
    refusals = count;
    code = error;
    let waits = 0;
    const task = withFileLock(KEY, () => "ran", { lockDir, ...FAST, sleep: () => { waits += 1; } });
    if (succeeds) assert.equal(await task, "ran");
    else await assert.rejects(task, { code });
    assert.equal(waits, retries);
    assert.equal(attempts, retries + 1);
    assert.deepEqual(fs.readdirSync(lockDir), []);
  }
});

test("a waiter that died while removing an abandoned lock does not block the next one", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const abandoned = JSON.stringify(await abandonLock(lockDir));
  // The claim already exists when this waiter asks for it, and its holder died.
  const original = fs.openSync;
  let claim;
  t.after(() => { fs.openSync = original; });
  fs.openSync = (file, flags, ...rest) => {
    if (!claim && flags === "wx" && String(file).startsWith(`${lockPath}.`)) {
      claim = String(file);
      fs.writeFileSync(claim, abandoned);
    }
    return original(file, flags, ...rest);
  };

  assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST }), "ran");
  assert.ok(claim);
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

test("a lock whose holder cannot be proven dead is kept until it expires", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const abandoned = await abandonLock(lockDir);
  const { scope: _scope, ...withoutScope } = abandoned;
  const kept = {
    "written by another host or PID namespace": JSON.stringify({ ...abandoned, scope: "another-host" }),
    "written by an earlier agent version": JSON.stringify(withoutScope),
    "created but not written yet": "",
    "partly written": JSON.stringify(abandoned).slice(0, 12),
    "without a usable process ID": JSON.stringify({ ...abandoned, pid: 0 }),
    "held by a running process": JSON.stringify({ ...abandoned, pid: process.pid }),
  };
  for (const [name, content] of Object.entries(kept)) {
    await t.test(name, async () => {
      fs.writeFileSync(lockPath, content);
      await assert.rejects(withFileLock(KEY, async () => "ran", { lockDir, ...HELD }), /timed out after 300 ms/);
      assert.equal(fs.readFileSync(lockPath, "utf8"), content);
      // The existing expiry still applies.
      const expired = new Date(Date.now() - 60_000);
      fs.utimesSync(lockPath, expired, expired);
      assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST, staleMs: 1000 }), "ran");
      assert.deepEqual(fs.readdirSync(lockDir), []);
    });
  }
});

test("a process that exists but cannot be signalled still holds its lock", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  await abandonLock(lockDir);
  const original = process.kill;
  t.after(() => { process.kill = original; });
  process.kill = () => { throw Object.assign(new Error("kill EPERM"), { code: "EPERM" }); };
  await assert.rejects(withFileLock(KEY, async () => "ran", { lockDir, ...HELD }), /timed out after 300 ms/);
  assert.equal(fs.existsSync(lockPath), true);
});

test("a task that outlives its lock does not release the lock of its successor", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  await withFileLock(KEY, async () => {
    fs.renameSync(lockPath, `${lockPath}.old`);
    fs.writeFileSync(lockPath, "successor");
  }, { lockDir, ...FAST });
  assert.equal(fs.readFileSync(lockPath, "utf8"), "successor");
});
