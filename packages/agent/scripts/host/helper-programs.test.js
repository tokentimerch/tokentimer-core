"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { withPrograms } = require("./helper-programs");

const node = (source, ...args) => ({ command: process.execPath, args: ["-e", source, ...args] });

/** A program that ignores a polite stop and records its pid once it runs. */
function stubborn(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-helper-programs-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = path.join(directory, "pid");
  return {
    command: node(`process.on("SIGTERM", () => {}); setInterval(() => {}, 1000); console.log("helper is up");
      fs.writeFileSync(process.argv[1] + ".tmp", String(process.pid)); fs.renameSync(process.argv[1] + ".tmp", process.argv[1]);`, file),
    started: () => fs.existsSync(file),
    assertStopped() {
      const pid = Number(fs.readFileSync(file, "utf8"));
      assert.throws(() => process.kill(pid, 0), { code: "ESRCH" }, "the program must be stopped");
    },
  };
}

const never = () => false;
const unused = () => assert.fail("the task must not run");

test("a program that refuses its options fails at once, with its output, and stops the others", async (t) => {
  const other = stubborn(t);
  const refused = node(`const wait = setInterval(() => { if (!fs.existsSync(process.argv[1])) return;
    console.error("flag provided but not defined: -example"); process.exit(2); }, 50);`, other.command.args[2]);
  await assert.rejects(withPrograms([other.command, refused], never, unused),
    /stopped before it was ready: exited with code 2\n[^]*helper is up\n[^]*flag provided but not defined: -example/);
  other.assertStopped();
});

test("a missing program is reported by name", async () => {
  await assert.rejects(withPrograms([{ command: "tt-no-such-program", args: [] }], never, unused),
    /tt-no-such-program stopped before it was ready: .*ENOENT/);
});

test("programs that never answer are stopped after the delay", async (t) => {
  const program = stubborn(t);
  await assert.rejects(withPrograms([program.command], never, unused, { timeoutMs: 3000 }),
    /not ready after 3000 ms\n--- .*\(running\)\nhelper is up/);
  program.assertStopped();
});

test("programs are stopped after the task, whether it passes or fails", async (t) => {
  const passing = stubborn(t);
  assert.equal(await withPrograms([passing.command], passing.started, () => "done"), "done");
  passing.assertStopped();

  const failing = stubborn(t);
  const cause = new Error("renewal failed");
  await assert.rejects(withPrograms([failing.command], failing.started, () => Promise.reject(cause)), (error) => {
    assert.match(error.message, /^renewal failed\n--- /);
    assert.equal(error.cause, cause);
    return true;
  });
  failing.assertStopped();
});
