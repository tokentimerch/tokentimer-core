"use strict";

const { AssertionError } = require("node:assert");
const { randomUUID } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const stages = [
  "setup",
  "candidate-pack",
  "scm-install",
  "scm-activation",
  "enrollment",
  "scm-identity",
  "bootstrap-scrub",
  "adoption",
  "journey",
  "cleanup",
];
const journeySteps = new Set([
  "installer-swap", "installer-pe", "first-rename", "second-rename", "installer-upgrade",
  "upgrade-service", "upgrade-state", "upgrade-heartbeat", "upgrade-token-file",
  "encoding-service", "encoding-input", "encoding-custody", "encoding-inventory",
  "encoding-backup", "encoding-utf8-bom", "encoding-utf16le-bom", "encoding-utf16be-bom",
  "encoding-restore", "encoding-restart", "encoding-heartbeat", "encoding-proof",
  "wrong-key", "adaptive-window", "first-renewal", "second-renewal", "streamed-logs",
  "interrupted-renewal", "capture-agent", "interrupt-agent", "release-dns", "reconcile-lease", "reconcile-key",
  "verified-rollback", "rollback-original", "rollback-original-native", "rollback-original-sni",
  "rollback-original-iis", "rollback-original-binding",
  "rollback-original-shadow", "rollback-original-profile", "rollback-original-agent",
  "rollback-original-port", "rollback-original-sibling", "rollback-sibling", "rollback-shadow",
  "rollback-failure", "rollback-failure-claim", "rollback-failure-dispatch", "rollback-failure-status", "rollback-failure-message",
  "rollback-evidence", "rollback-retry", "rollback-final", "public-retirement", "reregistration",
  "installed-handoff", "output-privacy",
]);
const publicErrorClasses = [
  [AssertionError, "AssertionError"],
  [AggregateError, "AggregateError"],
  [RangeError, "RangeError"],
  [SyntaxError, "SyntaxError"],
  [TypeError, "TypeError"],
  [Error, "Error"],
];
const publicErrorCodes = new Set([
  "ERR_ASSERTION",
  "ERR_WINDOWS_INSTALL_FAILED",
  "ERR_WINDOWS_INSTALL_TIMEOUT",
  "ERR_WINDOWS_INSTALL_SOURCE_PREFLIGHT",
  "ERR_WINDOWS_INSTALL_RUNTIME_PREFLIGHT",
  "ERR_WINDOWS_INSTALL_ROOT_PREFLIGHT",
  "ERR_WINDOWS_INSTALL_PACKAGE_PREFLIGHT",
  "ERR_WINDOWS_INSTALL_RECOVERY",
  "ERR_WINDOWS_INSTALL_STAGING",
  "ERR_WINDOWS_INSTALL_PREPARATION",
  "ERR_WINDOWS_INSTALL_ACTIVATION",
  "ERR_WINDOWS_INSTALL_HEALTH",
  "ERR_WINDOWS_INSTALL_ROLLED_BACK",
  "EACCES",
  "ECONNREFUSED",
  "ECONNRESET",
  "ENOENT",
  "EPERM",
  "ETIMEDOUT",
]);

async function runNamedScenario(testContext, name, work) {
  let result, failure, failed = false;
  await testContext.test(name, async () => {
    try { result = await work(); } catch (error) { failed = true; failure = error; throw error; }
  });
  if (failed) throw failure;
  return result;
}

/**
 * Last installer message for the public report: the text after the last
 * `install-agent: ERROR:`, or the start of stderr when PowerShell stopped the
 * script itself. Tokens, addresses, paths, account names and long values are
 * replaced before the text is shortened.
 */
function publicInstallerMessage(stderr) {
  const text = String(stderr ?? "").replace(/\s+/g, " ").trim(), marker = "install-agent: ERROR: ";
  const start = text.lastIndexOf(marker);
  return (start < 0 ? text : text.slice(start + marker.length))
    .replace(/tt[a-z]*_[^\s'"()]*/gi, "[token]")
    .replace(/[a-z][a-z0-9+.-]*:\/\/[^\s'"()]*/gi, "[url]")
    .replace(/[a-z]+:\\[^:;()'"<>|]*/gi, "[path]")
    .replace(/[^\s'"()]*\\[^\s'"()]*/g, "[path]")
    .replace(/[A-Za-z0-9+/=_.-]{32,}/g, "[data]")
    .replace(/[^\x20-\x7e]/g, "?")
    .slice(0, 400);
}

const installerFacts = new WeakMap();
/** Error of a failed installer run, with the facts that explain it later. */
function installerFailure(message, result, durationMs, failureCode) {
  const error = new Error(message), timedOut = result.error?.code === "ETIMEDOUT";
  error.code = timedOut ? "ERR_WINDOWS_INSTALL_TIMEOUT" : failureCode(result.stderr);
  installerFacts.set(error, {
    exitCode: Number.isInteger(result.status) ? result.status : null,
    durationMs: Math.round(durationMs),
    timedOut,
    message: publicInstallerMessage(result.stderr),
  });
  return error;
}

function describeFailure(error) {
  const errorClass = publicErrorClasses.find(([kind]) => error instanceof kind)?.[1] ?? "Other";
  const code = error instanceof Error
    ? Object.getOwnPropertyDescriptor(error, "code")?.value
    : undefined;
  const failure = { errorClass, errorCode: publicErrorCodes.has(code) ? code : null };
  if (installerFacts.has(error)) failure.installer = installerFacts.get(error);
  return failure;
}

function createNativeCheckpoint(repoRoot) {
  const directory = path.join(repoRoot, "qualification-results");
  const reportPath = path.join(directory, "windows-native-stage.json");
  fs.mkdirSync(directory, { recursive: true });

  let index = 0;
  let status = "running";
  let step = null;
  function write(stageIndex, outcome, failure = null) {
    const lastCompletedStage = outcome === "passed" ? stages[stageIndex] : stages[stageIndex - 1];
    const report = {
      schemaVersion: 1,
      stage: stages[stageIndex],
      lastCompletedStage: lastCompletedStage ?? null,
      outcome,
      failure,
    };
    // Keep the last complete checkpoint readable even when the process stops
    // between writing the next receipt and replacing the published sidecar.
    const temporaryPath = path.join(directory, ".windows-native-stage-" + randomUUID() + ".tmp");
    fs.writeFileSync(temporaryPath, JSON.stringify(report) + "\n", { flag: "wx", mode: 0o600 });
    try {
      fs.renameSync(temporaryPath, reportPath);
    } finally {
      fs.rmSync(temporaryPath, { force: true });
    }
  }

  write(index, status);
  return {
    journeyStep(value) {
      if (status !== "running" || stages[index] !== "journey" ||
          (value !== null && !journeySteps.has(value))) {
        throw new Error("Invalid native qualification step");
      }
      step = value;
    },
    advance(stage) {
      if (status !== "running" || index + 1 >= stages.length || stage !== stages[index + 1]) {
        throw new Error("Invalid native qualification checkpoint transition");
      }
      write(index + 1, "running");
      index++;
      step = null;
    },
    finish() {
      if (status !== "running" || stages[index] !== "cleanup") {
        throw new Error("Native qualification cannot finish before cleanup");
      }
      write(index, "passed");
      status = "passed";
    },
    /** `facts` must already be public: fixed values and numbers only. */
    fail(error, facts = null) {
      if (status !== "running") return;
      const failure = describeFailure(error);
      if (step !== null) failure.step = step;
      if (facts !== null) Object.assign(failure, facts);
      write(index, "failed", failure);
      status = "failed";
    },
  };
}

module.exports = { createNativeCheckpoint, installerFailure, runNamedScenario };
