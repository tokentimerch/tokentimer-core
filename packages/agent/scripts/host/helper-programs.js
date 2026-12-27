"use strict";

const path = require("node:path");
const { spawn } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");

const KEPT_OUTPUT = 4000;

function launch({ command, args, env = process.env }) {
  const child = spawn(command, args, { env, stdio: ["ignore", "pipe", "pipe"] });
  const program = { child, name: path.basename(command), output: "", ended: null };
  const keep = (chunk) => { program.output = (program.output + chunk).slice(-KEPT_OUTPUT); };
  child.stdout.on("data", keep);
  child.stderr.on("data", keep);
  program.closed = new Promise((resolve) => {
    child.on("error", (error) => { program.ended = error.message; resolve(); });
    child.on("close", (code, signal) => { program.ended ??= `exited with ${signal ?? `code ${code}`}`; resolve(); });
  });
  return program;
}

async function waitUntilReady(programs, ready, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const ended = programs.find((program) => program.ended);
    if (ended) throw new Error(`${ended.name} stopped before it was ready: ${ended.ended}`);
    if (await ready()) return;
    if (Date.now() >= deadline) throw new Error(`${programs.map(({ name }) => name).join(", ")} not ready after ${timeoutMs} ms`);
    await delay(200);
  }
}

/**
 * Runs `task` while helper programs are up. They are always stopped, also when
 * they fail to start: a program left running would keep this process alive. An
 * error carries the end of their output, so use only programs that log no secret.
 * @param {Array<{ command: string, args: string[], env?: object }>} commands
 * @param {() => boolean|Promise<boolean>} ready
 * @param {() => any} task
 * @param {{ timeoutMs?: number }} [options]
 */
async function withPrograms(commands, ready, task, { timeoutMs = 60_000 } = {}) {
  const programs = commands.map(launch);
  try {
    await waitUntilReady(programs, ready, timeoutMs);
    return await task();
  } catch (error) {
    const outputs = programs.map(({ name, output, ended }) =>
      `--- ${name} (${ended ?? "running"})\n${output.trim() || "no output"}`);
    throw new Error(`${error.message}\n${outputs.join("\n")}`, { cause: error });
  } finally {
    for (const { child } of programs) child.kill("SIGKILL");
    await Promise.all(programs.map(({ closed }) => closed));
  }
}

module.exports = { withPrograms };
