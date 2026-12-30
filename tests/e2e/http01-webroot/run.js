"use strict";

/**
 * Starts the HTTP-01 lab, runs its scenarios and removes everything it created.
 *
 *   node tests/e2e/http01-webroot/run.js
 *
 * Needs Docker with Compose v2. Two agent containers run in turn on the same
 * state volume, so the renewal also proves recovery after a restart.
 */

const { randomBytes } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const project = `tt-http01-${randomBytes(4).toString("hex")}`;

function compose(...args) {
  const { status, error } = spawnSync(
    "docker",
    ["compose", "--project-name", project, "--file", path.join(__dirname, "compose.yml"), ...args],
    { stdio: "inherit", timeout: 5 * 60 * 1000 },
  );
  if (error) console.error(error.message);
  return status === 0;
}

function runPhase(phase) {
  console.log(`\n# ${phase}`);
  return compose("run", "--rm", "--no-TTY", "--env", `LAB_PHASE=${phase}`, "agent",
    "--test", "--test-reporter=spec", "--test-timeout=90000", "/lab/scenarios.js");
}

let passed = false;
try {
  passed = compose("build", "--quiet", "agent") && runPhase("issue") && runPhase("renew");
  if (!passed) compose("logs", "--no-color", "--tail", "40", "ca", "web");
} finally {
  const cleaned = compose("down", "--volumes", "--rmi", "local", "--remove-orphans", "--timeout", "2");
  process.exitCode = passed && cleaned ? 0 : 1;
}
