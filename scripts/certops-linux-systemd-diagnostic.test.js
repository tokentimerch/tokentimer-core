"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { systemdFailureDiagnostic } = require("../tests/e2e/linux-systemd-real-journey");
test("systemd diagnostic reports only allowlisted states and fixed operation", () => {
  const responses = ["failed", "failed", "start-limit-hit"];
  const result = systemdFailureDiagnostic("start", { status: 1, signal: null }, () => ({ status: 0, stdout: responses.shift() }));
  assert.deepEqual(result, { action: "start", exitCode: 1, signal: null, timedOut: false, ActiveState: "failed", SubState: "failed", Result: "start-limit-hit" });
  assert.equal(systemdFailureDiagnostic("restart", { status: 1 }, () => ({ status: 1 })).action, "restart");
  assert.equal(systemdFailureDiagnostic("reload", { status: 1 }), undefined);
});
test("hostile output and unknown errors never enter the diagnostic", () => {
  const secret = "private fixture secret";
  const result = systemdFailureDiagnostic("stop", { status: null, signal: secret, error: { code: "ETIMEDOUT", message: secret }, stderr: secret }, () => ({ status: 0, stdout: secret }));
  assert.deepEqual(result, { action: "stop", exitCode: null, signal: null, timedOut: true, ActiveState: "other", SubState: "other", Result: "other" });
  assert.equal(JSON.stringify(result).includes(secret), false);
  assert.equal(systemdFailureDiagnostic("stop", { status: 1 }, () => { throw Error(secret); }).Result, "other");
});
