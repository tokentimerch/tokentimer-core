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
const WINDOWS = process.platform === "win32";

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

/** Starts a process and waits until it reports that it is ready. */
async function startReady(t, source, ...args) {
  const started = startProcess(source, ...args);
  t.after(() => started.child.kill("SIGKILL"));
  await Promise.race([
    once(started.child.stdout, "data"),
    started.closed.then(({ stderr }) => { throw new Error(`Process stopped early: ${stderr}`); }),
  ]);
  return { pid: started.child.pid, kill: () => { started.child.kill("SIGKILL"); return started.closed; } };
}

const STAY = "console.log('ready');return new Promise(()=>setInterval(()=>{},1000));";
const HOLD = `await withFileLock(KEY,()=>{${STAY}},{lockDir:process.argv[2]});`;
/** What earlier agent versions do: they keep the file open, but shared. */
const HOLD_AS_EARLIER_VERSION = `const file=process.argv[2];const handle=fs.openSync(file,"wx");fs.writeFileSync(handle,process.argv[3].replace('"PID"',process.pid));globalThis.held=handle;${STAY}`;

/** Leaves the lock of a real process that was killed while holding it. */
async function abandonLock(t, lockDir) {
  const holder = await startReady(t, HOLD, lockDir);
  await holder.kill();
  return JSON.parse(fs.readFileSync(path.join(lockDir, LOCK_NAME), "utf8"));
}

function assertHeld(lockDir) {
  return assert.rejects(withFileLock(KEY, async () => "ran", { lockDir, ...HELD }), /timed out after 300 ms/);
}

test("the lock of a killed process is taken over without waiting for its expiry", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const record = await abandonLock(t, lockDir);
  assert.ok(Number.isInteger(record.pid) && record.scope.startsWith(os.hostname()));

  assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST }), "ran");
  assert.equal(fs.existsSync(lockPath), false);
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

test("processes waiting for the same abandoned lock never run together", async (t) => {
  const { lockDir } = createLockDir(t);
  await abandonLock(t, lockDir);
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

// skip-reason: platform - on Windows the open file itself is the lock
test("POSIX: a waiter never removes the lock that a faster waiter has just taken", { skip: WINDOWS }, async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const live = await withFileLock(KEY, async () => fs.readFileSync(lockPath, "utf8"), { lockDir, ...FAST });
  await abandonLock(t, lockDir);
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

  await assertHeld(lockDir);
  assert.equal(replaced, true);
  assert.equal(fs.readFileSync(lockPath, "utf8"), live);
  assert.deepEqual(fs.readdirSync(lockDir), [LOCK_NAME]);
});

// skip-reason: platform - on Windows the open file itself is the lock
test("POSIX: a waiter that died while removing an abandoned lock does not block the next one", { skip: WINDOWS }, async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const abandoned = JSON.stringify(await abandonLock(t, lockDir));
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

test("the lock of a killed process is taken over when its process ID is used again", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const abandoned = await abandonLock(t, lockDir);
  const other = await startReady(t, STAY);
  for (const [name, pid] of [["by another program", other.pid], ["by the waiter itself", process.pid]]) {
    await t.test(name, async () => {
      fs.writeFileSync(lockPath, JSON.stringify({ ...abandoned, pid }));
      assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, pollMs: 5, waitTimeoutMs: 2000 }), "ran");
      assert.deepEqual(fs.readdirSync(lockDir), []);
    });
  }
});

test("a process ID used again during the wait does not keep the lock", async (t) => {
  const { lockDir } = createLockDir(t);
  const holder = await startReady(t, HOLD, lockDir);
  // The system gives the process ID to another program as soon as the holder dies.
  const { kill } = process, { readFileSync } = fs;
  t.after(() => { process.kill = kill; fs.readFileSync = readFileSync; });
  process.kill = (pid, signal) => (pid === holder.pid && signal === 0 ? true : kill.call(process, pid, signal));
  fs.readFileSync = (file, ...rest) => {
    try {
      return readFileSync(file, ...rest);
    } catch (err) {
      if (file !== `/proc/${holder.pid}/stat`) throw err;
      return readFileSync("/proc/self/stat", ...rest);
    }
  };

  let ran = false;
  const waiter = withFileLock(KEY, async () => { ran = true; }, { lockDir, ...FAST });
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.equal(ran, false);
  const killedAt = performance.now();
  await holder.kill();
  await waiter;
  assert.ok(performance.now() - killedAt < 5000);
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

// skip-reason: platform - Windows never keeps the process ID of a dead process
test("POSIX: a killed process that nobody has reaped does not keep its lock", { skip: process.platform !== "linux", timeout: 20_000 }, async (t) => {
  const { lockDir } = createLockDir(t);
  const program = `const {withFileLock}=require(process.argv[1]);withFileLock(${JSON.stringify(KEY)},()=>{console.log(process.pid);return new Promise(()=>setInterval(()=>{},1000));},{lockDir:process.argv[2]});`;
  // The shell becomes a program that never waits for its child.
  const parent = spawn("sh", ["-c", '"$0" -e "$1" "$2" "$3" & exec sleep 60', process.execPath, program, path.join(__dirname, "lockfile.js"), lockDir], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  t.after(() => parent.kill("SIGKILL"));
  const pid = Number(String((await once(parent.stdout, "data"))[0]));
  process.kill(pid, "SIGKILL");
  while (!/\) Z /.test(fs.readFileSync(`/proc/${pid}/stat`, "utf8"))) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(process.kill(pid, 0), true);
  assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST }), "ran");
});

test("a running process keeps its lock, whichever agent version took it", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const record = await abandonLock(t, lockDir);
  fs.unlinkSync(lockPath);
  const versions = {
    "this version": [HOLD, lockDir],
    "a version that records its host": [HOLD_AS_EARLIER_VERSION, lockPath, JSON.stringify({ pid: "PID", scope: record.scope, acquiredAt: Date.now(), key: KEY })],
    "a version that records only its process": [HOLD_AS_EARLIER_VERSION, lockPath, JSON.stringify({ pid: "PID", acquiredAt: Date.now(), key: KEY })],
    "a version that has not written its record yet": [HOLD_AS_EARLIER_VERSION, lockPath, ""],
  };
  for (const [name, args] of Object.entries(versions)) {
    await t.test(name, async (t) => {
      const holder = await startReady(t, ...args);
      await assertHeld(lockDir);
      assert.equal(fs.existsSync(lockPath), true);
      await holder.kill();
      // Elsewhere than on Windows, only a complete record proves its death.
      const staleMs = WINDOWS || name.includes("host") || name === "this version" ? undefined : 1;
      assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, pollMs: 5, waitTimeoutMs: 2000, staleMs }), "ran");
      assert.deepEqual(fs.readdirSync(lockDir), []);
    });
  }
});

// skip-reason: platform - requires Windows file sharing rules
test("win32 refuses to open, move or remove the lock while it is held", { skip: !WINDOWS }, async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  // If Node.js or libuv ever drops this option, nothing else separates two holders.
  const attempts = {
    read: () => fs.closeSync(fs.openSync(lockPath, "r")),
    write: () => fs.closeSync(fs.openSync(lockPath, "r+")),
    move: () => fs.renameSync(lockPath, `${lockPath}.moved`),
    remove: () => fs.unlinkSync(lockPath),
  };
  await withFileLock(KEY, async () => {
    for (const [name, attempt] of Object.entries(attempts)) assert.throws(attempt, { code: "EBUSY" }, name);
    // Even long after the age at which other platforms give up.
    await assert.rejects(withFileLock(KEY, async () => "ran", { lockDir, ...HELD, staleMs: 1 }), /timed out after 300 ms/);
  }, { lockDir, ...FAST });
  assert.deepEqual(fs.readdirSync(lockDir), []);
});

test("a lock file that proves nothing about its holder", async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  const abandoned = await abandonLock(t, lockDir);
  const { start: _start, ...withoutStart } = abandoned, { scope: _scope, ...withoutScope } = withoutStart;
  const kept = {
    "written by another host or PID namespace": JSON.stringify({ ...abandoned, scope: "another-host" }),
    "written by a version that records only its process": JSON.stringify(withoutScope),
    "written by a version that does not record the start time": JSON.stringify({ ...withoutStart, pid: process.pid }),
    "created but not written yet": "",
    "partly written": JSON.stringify(abandoned).slice(0, 12),
    "without a usable process ID": JSON.stringify({ ...abandoned, pid: 0 }),
    "damaged": "\0\0{]",
  };
  for (const [name, content] of Object.entries(kept)) {
    await t.test(name, async () => {
      fs.writeFileSync(lockPath, content);
      if (WINDOWS) {
        // Nobody has it open, so it is free.
        assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...HELD }), "ran");
        assert.deepEqual(fs.readdirSync(lockDir), []);
        return;
      }
      await assertHeld(lockDir);
      assert.equal(fs.readFileSync(lockPath, "utf8"), content);
      // The existing expiry still applies.
      const expired = new Date(Date.now() - 60_000);
      fs.utimesSync(lockPath, expired, expired);
      assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST, staleMs: 1000 }), "ran");
      assert.deepEqual(fs.readdirSync(lockDir), []);
    });
  }
});

// skip-reason: platform - on Windows the open file itself is the lock
test("POSIX: a lock file that cannot be read is kept until it expires", { skip: WINDOWS }, async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  await abandonLock(t, lockDir);
  const { openSync } = fs;
  t.after(() => { fs.openSync = openSync; });
  fs.openSync = (file, flags, ...rest) => {
    if (file === lockPath && flags === "r") throw Object.assign(new Error("open EACCES"), { code: "EACCES" });
    return openSync(file, flags, ...rest);
  };
  await assertHeld(lockDir);
  const expired = new Date(Date.now() - 60_000);
  fs.utimesSync(lockPath, expired, expired);
  assert.equal(await withFileLock(KEY, async () => "ran", { lockDir, ...FAST, staleMs: 1000 }), "ran");
});

// skip-reason: platform - on Windows the open file itself is the lock
test("POSIX: a process that exists but cannot be signalled still holds its lock", { skip: WINDOWS }, async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  await abandonLock(t, lockDir);
  const original = process.kill;
  t.after(() => { process.kill = original; });
  process.kill = () => { throw Object.assign(new Error("kill EPERM"), { code: "EPERM" }); };
  await assertHeld(lockDir);
  assert.equal(fs.existsSync(lockPath), true);
});

// skip-reason: platform - on Windows the open file itself is the lock
test("POSIX: a task that outlives its lock does not release the lock of its successor", { skip: WINDOWS }, async (t) => {
  const { lockDir, lockPath } = createLockDir(t);
  await withFileLock(KEY, async () => {
    fs.renameSync(lockPath, `${lockPath}.old`);
    fs.writeFileSync(lockPath, "successor");
  }, { lockDir, ...FAST });
  assert.equal(fs.readFileSync(lockPath, "utf8"), "successor");
});
