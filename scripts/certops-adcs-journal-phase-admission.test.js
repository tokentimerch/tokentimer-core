"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const { createRequire } = require("node:module");
const path = require("node:path");
const { test } = require("node:test");

const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const workflow = yaml.load(fs.readFileSync(path.join(__dirname,
  "../.github/workflows/certops-enterprise-adcs-journal-phase-experiment.yml"), "utf8"));
const { preflight, lab } = workflow.jobs;
const phases = ["keygen_intent", "prepared", "submitting", "installing"];
const trustedMain = "github.ref == 'refs/heads/main' && vars.CERTOPS_ADCS_LAB_ENABLED == 'true'";

test("journal phase admission is unprivileged and precedes protected review", () => {
  assert.deepEqual(workflow.permissions, { contents: "read" });
  assert.deepEqual(workflow.on.workflow_dispatch.inputs.phase.options, phases);
  assert.equal(preflight.if, trustedMain);
  assert.equal(lab.if, trustedMain);
  assert.deepEqual(preflight.permissions, {});
  assert.equal(Object.hasOwn(preflight, "environment"), false);
  assert.equal(preflight.steps.length, 1);
  const [check] = preflight.steps;
  assert.deepEqual(Object.keys(check).sort(), ["env", "name", "run", "shell"]);
  assert.equal(check.shell, "pwsh");
  assert.deepEqual(check.env, { JOURNAL_PHASE: "${{ inputs.phase }}" });
  assert.equal(lab.needs, "preflight");
  assert.equal(lab.environment, "certops-adcs-lab");
  assert.deepEqual(lab.permissions, { contents: "read", "id-token": "write" });
});

test("only exact supported journal phase values pass the input check", () => {
  const script = preflight.steps[0].run;
  const list = phases.map((phase) => "'" + phase + "'").join(", ");
  assert.equal(script, [
    "if ($env:JOURNAL_PHASE -cnotin @(" + list + ")) {",
    "  throw 'This journal phase is unavailable through the experimental runner'",
    "}",
    "",
  ].join("\n"));
  for (const [phase, accepted] of [
    ...phases.map((phase) => [phase, true]),
    ...["accepted-before-bind", "bound-before-complete", "", "Installing"].map((phase) => [phase, false]),
  ]) {
    const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", script], {
      encoding: "utf8",
      timeout: 10000,
      windowsHide: true,
      env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, JOURNAL_PHASE: phase },
    });
    assert.ifError(result.error);
    if (accepted) {
      assert.equal(result.status, 0, result.stderr);
    } else {
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, /This journal phase is unavailable/);
    }
  }
});
