"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { createNativeCheckpoint, installerFailure } = require("../e2e/helpers/certops-windows-native-checkpoint");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-native-checkpoint-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const directory = path.join(root, "qualification-results");
  const file = path.join(directory, "windows-native-stage.json");
  return {
    checkpoint: createNativeCheckpoint(root),
    directory,
    readText: () => fs.readFileSync(file, "utf8"),
    read: () => JSON.parse(fs.readFileSync(file, "utf8")),
  };
}

test("journey failures disclose only the selected installer check", (t) => {
  const { checkpoint, read, readText } = fixture(t);
  assert.throws(() => checkpoint.journeyStep("first-rename"));
  for (const stage of ["candidate-pack", "scm-install", "scm-activation", "enrollment",
    "scm-identity", "bootstrap-scrub", "adoption", "journey"]) checkpoint.advance(stage);
  for (const step of ["wrong-key", "adaptive-window", "first-renewal", "second-renewal", "streamed-logs",
    "interrupted-renewal", "capture-agent", "interrupt-agent", "release-dns", "reconcile-lease", "reconcile-key",
    "verified-rollback", "rollback-original", "rollback-original-native", "rollback-original-sni",
    "rollback-original-iis", "rollback-original-binding",
    "rollback-original-shadow", "rollback-original-profile", "rollback-original-agent",
    "rollback-original-port", "rollback-original-sibling", "rollback-sibling", "rollback-shadow",
    "rollback-failure", "rollback-failure-claim", "rollback-failure-dispatch", "rollback-failure-status", "rollback-failure-message",
    "rollback-evidence", "rollback-retry", "rollback-final", "public-retirement", "reregistration",
    "installed-handoff", "output-privacy"]) checkpoint.journeyStep(step);
  checkpoint.journeyStep("installer-swap");
  checkpoint.journeyStep("installer-pe");
  checkpoint.journeyStep("first-rename");
  assert.throws(() => checkpoint.journeyStep("sensitive-input"));
  checkpoint.fail(new assert.AssertionError({ message: "sensitive-input" }));
  assert.deepEqual(read().failure, {
    errorClass: "AssertionError", errorCode: "ERR_ASSERTION", step: "first-rename",
  });
  assert.equal(readText().includes("sensitive-input"), false);
  assert.throws(() => checkpoint.journeyStep("second-rename"));

  const next = fixture(t);
  for (const stage of ["candidate-pack", "scm-install", "scm-activation", "enrollment",
    "scm-identity", "bootstrap-scrub", "adoption", "journey"]) next.checkpoint.advance(stage);
  next.checkpoint.journeyStep("second-rename");
  for (const step of ["installer-upgrade", "upgrade-service", "upgrade-state", "upgrade-heartbeat", "upgrade-token-file"]) next.checkpoint.journeyStep(step);
  next.checkpoint.journeyStep(null);
  next.checkpoint.fail(new Error("sensitive-input"));
  assert.deepEqual(next.read().failure, { errorClass: "Error", errorCode: null });
});

test("encoding diagnostics persist the original phase without native output", (t) => {
  const { checkpoint, read, readText } = fixture(t);
  for (const stage of ["candidate-pack", "scm-install", "scm-activation", "enrollment",
    "scm-identity", "bootstrap-scrub", "adoption", "journey"]) checkpoint.advance(stage);
  const { CASES } = require("../e2e/helpers/certops-windows-config-encoding");
  for (const phase of ["service", "input", "custody", "inventory", "backup", ...CASES,
    "restore", "restart", "heartbeat", "proof"]) checkpoint.journeyStep("encoding-" + phase);
  assert.throws(() => checkpoint.journeyStep("encoding-private-input"));
  checkpoint.journeyStep("encoding-" + CASES[1]);
  checkpoint.fail(new Error("private-input"));
  checkpoint.fail(new Error("cleanup"));
  assert.deepEqual(read().failure, { errorClass: "Error", errorCode: null, step: "encoding-utf16le-bom" });
  assert.equal(readText().includes("private-input"), false);
});

test("native qualification records entered and completed stages and finishes after cleanup", (t) => {
  const { checkpoint, directory, read } = fixture(t);
  assert.deepEqual(read(), {
    schemaVersion: 1,
    stage: "setup",
    lastCompletedStage: null,
    outcome: "running",
    failure: null,
  });
  assert.throws(() => checkpoint.finish(), /^Error: Native qualification cannot finish before cleanup$/);
  const stages = [
    "setup", "candidate-pack", "scm-install", "scm-activation", "enrollment",
    "scm-identity", "bootstrap-scrub", "adoption", "journey", "cleanup",
  ];
  for (const [index, stage] of stages.entries()) {
    if (index === 0) continue;
    checkpoint.advance(stage);
    assert.deepEqual(read(), {
      schemaVersion: 1,
      stage,
      lastCompletedStage: stages[index - 1],
      outcome: "running",
      failure: null,
    });
  }
  checkpoint.finish();
  assert.deepEqual(read(), {
    schemaVersion: 1,
    stage: "cleanup",
    lastCompletedStage: "cleanup",
    outcome: "passed",
    failure: null,
  });
  assert.deepEqual(fs.readdirSync(directory), ["windows-native-stage.json"]);
});

test("assertion values, messages, stacks and unknown error codes cannot appear in the receipt", (t) => {
  const { checkpoint, read, readText } = fixture(t);
  const raw = "ttboot_synthetic-checkpoint-sentinel C:\\private\\fixture.txt";
  assert.throws(() => checkpoint.advance(raw), /^Error: Invalid native qualification checkpoint transition$/);
  checkpoint.advance("candidate-pack");
  checkpoint.advance("scm-install");
  const failure = new assert.AssertionError({
    message: raw, actual: { bootstrapToken: raw }, expected: { secret: raw },
  });
  failure.stack = raw;
  failure.code = raw;
  checkpoint.fail(failure);
  checkpoint.fail(new AggregateError([new Error(raw)], raw));
  assert.deepEqual(read(), {
    schemaVersion: 1,
    stage: "scm-install",
    lastCompletedStage: "candidate-pack",
    outcome: "failed",
    failure: { errorClass: "AssertionError", errorCode: null },
  });
  assert.ok(!readText().includes(raw));
});

test("native qualification retains only recognized public error codes", (t) => {
  const { checkpoint, read } = fixture(t);
  const failure = new Error("unserialized diagnostics");
  failure.code = "ETIMEDOUT";
  checkpoint.fail(failure);
  assert.deepEqual(read().failure, { errorClass: "Error", errorCode: "ETIMEDOUT" });
});

test("installer preflight exposes only recognized categories, never native stderr", (t) => {
  const { installerFailureCode } = require("../e2e/windows-real-journey");
  const sensitive = "ttboot_synthetic C:\\private\\fixture";
  const cases = [
    ["use a verified package extracted into a protected directory (" + sensitive + ")", "ERR_WINDOWS_INSTALL_SOURCE_PREFLIGHT"],
    ["packaged Node runtime validation failed (" + sensitive + ")", "ERR_WINDOWS_INSTALL_RUNTIME_PREFLIGHT"],
    ["installation preflight refused; " + sensitive, "ERR_WINDOWS_INSTALL_ROOT_PREFLIGHT"],
    ["native package preflight failed; " + sensitive, "ERR_WINDOWS_INSTALL_PACKAGE_PREFLIGHT"],
    ["interrupted upgrade recovery failed; " + sensitive, "ERR_WINDOWS_INSTALL_RECOVERY"],
    ["recovery_required: package staging failed; " + sensitive, "ERR_WINDOWS_INSTALL_STAGING"],
    ["failed to stage the agent package; " + sensitive, "ERR_WINDOWS_INSTALL_STAGING"],
    ["preparation incomplete; " + sensitive, "ERR_WINDOWS_INSTALL_PREPARATION"],
    ["upgrade preparation failed; " + sensitive, "ERR_WINDOWS_INSTALL_PREPARATION"],
    ["recovery_required: package activation failed; " + sensitive, "ERR_WINDOWS_INSTALL_ACTIVATION"],
    ["failed to activate the staged agent package; the previous install was preserved (" + sensitive + ")", "ERR_WINDOWS_INSTALL_ACTIVATION"],
    ["recovery_required: upgrade health check failed; " + sensitive, "ERR_WINDOWS_INSTALL_HEALTH"],
    ["upgrade failed its health check; " + sensitive, "ERR_WINDOWS_INSTALL_HEALTH"],
    ["upgrade failed its post-install health check and was rolled back to the previous version; " + sensitive, "ERR_WINDOWS_INSTALL_ROLLED_BACK"],
    ["upgrade failed its health check spoof; " + sensitive, "ERR_WINDOWS_INSTALL_FAILED"],
    ["other " + sensitive, "ERR_WINDOWS_INSTALL_FAILED"],
  ];
  for (const [message, code] of cases) {
    const { checkpoint, read, readText } = fixture(t);
    checkpoint.advance("candidate-pack");
    checkpoint.advance("scm-install");
    const failure = new Error(sensitive);
    failure.code = installerFailureCode("install-agent: ERROR: " + message + "\r\n");
    checkpoint.fail(failure);
    assert.deepEqual(read().failure, { errorClass: "Error", errorCode: code });
    assert.ok(!readText().includes("ttboot_synthetic"));
    assert.ok(!readText().includes("private"));
  }
});

test("a failed installer run records its exit code, duration, time limit and cleaned message", (t) => {
  const { installerFailureCode } = require("../e2e/windows-real-journey");
  const record = (result) => {
    const { checkpoint, read, readText } = fixture(t);
    checkpoint.fail(installerFailure("unserialized diagnostics", result, 1234.6, installerFailureCode));
    assert.doesNotMatch(readText(), /synthetic|private|unserialized|LAB-HOST|127\.0\.0\.1|0a1b/);
    return read().failure;
  };
  assert.deepEqual(record({ status: 1, stderr: "install-agent: ERROR: failed to activate the staged agent package; the previous install was preserved " +
    "(Access to the path 'C:\\private folder\\synthetic\\app' is denied.)\r\n" }), {
    errorClass: "Error", errorCode: "ERR_WINDOWS_INSTALL_ACTIVATION",
    installer: {
      exitCode: 1, durationMs: 1235, timedOut: false,
      message: "failed to activate the staged agent package; the previous install was preserved (Access to the path '[path]' is denied.)",
    },
  });
  // PowerShell itself stopped the script: the message has no installer prefix.
  assert.deepEqual(record({ status: 1, stderr: "Remove-Item : Cannot remove item C:\\private folder\\app.previous.12\\bin: \r\nAccess to the path \r\n'tokentimer-agent-host-amd64.exe' is denied." }), {
    errorClass: "Error", errorCode: "ERR_WINDOWS_INSTALL_FAILED",
    installer: {
      exitCode: 1, durationMs: 1235, timedOut: false,
      message: "Remove-Item : Cannot remove item [path]: Access to the path 'tokentimer-agent-host-amd64.exe' is denied.",
    },
  });
  assert.deepEqual(record({
    status: null, error: Object.assign(new Error("private"), { code: "ETIMEDOUT" }),
    stderr: "ttboot_synthetic-token http://127.0.0.1:4000/private LAB-HOST\\synthetic " + "0a1b".repeat(10),
  }), {
    errorClass: "Error", errorCode: "ERR_WINDOWS_INSTALL_TIMEOUT",
    installer: { exitCode: null, durationMs: 1235, timedOut: true, message: "[token] [url] [path] [data]" },
  });
  assert.equal(record({ status: 1, stderr: "long ".repeat(200) }).installer.message.length, 400);
});

test("the failure recorder never evaluates an injected error-code getter", (t) => {
  const { checkpoint, read } = fixture(t);
  const failure = new Error("unserialized diagnostics");
  Object.defineProperty(failure, "code", { get() { assert.fail("code getter must not run"); } });
  checkpoint.fail(failure);
  assert.deepEqual(read().failure, { errorClass: "Error", errorCode: null });
});

const { assertBootstrapEnvironmentScrubbed } = require("../e2e/windows-real-journey");

function scrubFixture(t) {
  const configDir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-bootstrap-scrub-"));
  t.after(() => fs.rmSync(configDir, { recursive: true, force: true }));
  return {
    configDir,
    bootstrapFile: path.join(configDir, "bootstrap.env"),
    agentId: "qualification-agent",
    workspaceId: "qualification-workspace",
  };
}

test("bootstrap scrub check waits for the first authenticated heartbeat before reading the registry", async (t) => {
  const input = scrubFixture(t);
  fs.writeFileSync(input.bootstrapFile, "SYNTHETIC_BOOTSTRAP_ONLY");
  let heartbeat = false;
  let registryReads = 0;

  await assertBootstrapEnvironmentScrubbed({
    ...input,
    pool: { async query(sql, params) {
      assert.match(sql, /last_seen_at IS NOT NULL/);
      assert.match(sql, /retired_at IS NULL/);
      assert.deepEqual(params, [input.workspaceId, input.agentId]);
      return { rows: heartbeat ? [{}] : [] };
    } },
    async waitFor(check) {
      assert.equal(await check(), false);
      assert.equal(registryReads, 0);
      fs.unlinkSync(input.bootstrapFile);
      heartbeat = true;
      assert.equal(await check(), true);
    },
    run(program, args) {
      assert.equal(program, "reg.exe");
      assert.deepEqual(args, ["query", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\TokenTimerAgent", "/v", "Environment"]);
      assert.equal(heartbeat, true);
      registryReads++;
      return "Environment    REG_MULTI_SZ    TOKENTIMER_AGENT_CONFIG_DIR=C:\\synthetic";
    },
  });
  assert.equal(registryReads, 1);
});

test("bootstrap scrub check fails when no authenticated heartbeat appears", async (t) => {
  await assert.rejects(assertBootstrapEnvironmentScrubbed({
    ...scrubFixture(t),
    pool: { async query() { return { rows: [] }; } },
    async waitFor(check) {
      assert.equal(await check(), false);
      throw new Error("synthetic heartbeat timeout");
    },
    run() { assert.fail("registry must not be read before the agent heartbeat"); },
  }), /^Error: synthetic heartbeat timeout$/);
});

test("bootstrap scrub check fails closed without including retained registry values", async (t) => {
  const input = scrubFixture(t);
  const retained = "synthetic-secret-must-not-be-reported";
  for (const name of ["TOKENTIMER_AGENT_BOOTSTRAP_TOKEN", "tokentimer_agent_bootstrap_token_id"]) {
    await assert.rejects(assertBootstrapEnvironmentScrubbed({
      ...input,
      pool: { async query() { return { rows: [{}] }; } },
      async waitFor(check) { assert.equal(await check(), true); },
      run() { return name + "=" + retained; },
    }), (error) => {
      assert.equal(error.code, "ERR_ASSERTION");
      assert.equal(error.actual, true);
      assert.equal(error.expected, false);
      assert.doesNotMatch(String(error), new RegExp(retained));
      return true;
    });
  }
});

test("bootstrap scrub check also rejects a remaining bootstrap file without reading it", async (t) => {
  const input = scrubFixture(t);
  const retained = "synthetic-file-value-not-reported";
  fs.writeFileSync(input.bootstrapFile, retained);
  await assert.rejects(assertBootstrapEnvironmentScrubbed({
    ...input,
    pool: { async query() { return { rows: [{}] }; } },
    async waitFor(check) { assert.equal(await check(), true); },
    run() { return "Environment    REG_MULTI_SZ    TOKENTIMER_AGENT_CONFIG_DIR=C:\\synthetic"; },
  }), (error) => {
    assert.equal(error.code, "ERR_ASSERTION");
    assert.equal(error.actual, false);
    assert.equal(error.expected, true);
    assert.doesNotMatch(String(error), new RegExp(retained));
    return true;
  });
});

test("native adoption failure receipts expose only fixed job and evidence values", async () => {
  const { readRenewalFailure } = require("../e2e/windows-adoption-retention-journey");
  const privateText = "synthetic-value-that-must-not-enter-receipts";
  const calls = [];
  const rows = [
    [{
      status: "failed",
      claim_id: "synthetic-claim",
      error_code: "AGENT_RESULT_FAILED",
      rejection_reason: privateText,
      failure_class: "acme-order",
      error_message: privateText,
    }],
    [
      { evidence_type: "validation.failed", step: "acme", summary: privateText },
      { evidence_type: "deployment.checked", step: privateText },
      { evidence_type: privateText, step: "verify" },
    ],
  ];
  const pool = { query: async (sql, params) => {
    calls.push({ sql, params });
    return { rows: rows.shift() };
  } };
  const receipt = await readRenewalFailure(pool, "workspace", "job");
  assert.deepEqual(receipt, {
    status: "failed",
    errorCode: "AGENT_RESULT_FAILED",
    rejectionReason: null,
    failureClass: "acme-order",
    evidence: [
      { type: "validation.failed", step: "acme" },
      { type: "deployment.checked", step: null },
    ],
  });
  assert.ok(!JSON.stringify(receipt).includes(privateText));
  assert.deepEqual(calls[0].params.slice(0, 2), ["workspace", "job"]);
  assert.deepEqual(calls[1].params.slice(0, 3), ["workspace", "job", "synthetic-claim"]);
  assert.match(calls[0].sql, /starts_with\(j\.error_message, known\.prefix\)/);
  for (const prefix of ["acme step failed with exit code ", "acme step failed:"]) {
    const index = calls[0].params[2].indexOf(prefix);
    assert.equal(calls[0].params[3][index], "acme-order");
  }
  assert.match(calls[1].sql, /claim_id=\$3/);
  assert.deepEqual(await readRenewalFailure({ query: async () => ({ rows: [{
    status: "rejected", error_code: privateText, rejection_reason: "target_out_of_scope",
    failure_class: privateText,
  }] }) }, "workspace", "job"), {
    status: "rejected", errorCode: null, rejectionReason: "target_out_of_scope", failureClass: null, evidence: [],
  });
});


test("a failed journey reports its last jobs and ACME clients without any text", async (t) => {
  const { readFailureFacts } = require("../e2e/windows-adoption-retention-journey");
  const privateText = "synthetic-value-that-must-not-enter-receipts", runId = "a".repeat(32);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-failure-facts-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(path.join(directory, "1-a.json"), JSON.stringify({
    schemaVersion: 1, platform: "win32", runId, delegatedExit: 1, acmeHints: ["dns-lock", privateText], private: privateText,
  }));
  const rows = [
    [
      { id: "failed-job", operation: "renew", status: "failed", attempt_count: 1, dispatches: 1, seconds: 151 },
      { id: "waiting-job", operation: privateText, status: privateText, attempt_count: privateText, dispatches: 0, seconds: 3, iis_code: privateText },
      { id: "refused-job", operation: "renew", status: "failed", attempt_count: 1, dispatches: 1, seconds: 42, iis_code: "VERIFY_FAILED", rolled_back: "true" },
    ],
    [{ status: "failed", claim_id: "claim", error_code: "AGENT_RESULT_FAILED", failure_class: "acme-order", error_message: privateText }],
    [{ evidence_type: "validation.failed", step: "acme", exit_code: "1", summary: privateText }],
    [{ status: "claimed" }],
    [{ status: "failed", error_code: "AGENT_RESULT_FAILED", failure_class: "iis-bind" }],
  ];
  const facts = await readFailureFacts({ query: async (sql, params) => {
    assert.equal(params[0], "workspace");
    return { rows: rows.shift() };
  } }, "workspace", { directory, runId });
  const { checkpoint, read, readText } = fixture(t);
  checkpoint.fail(new Error(privateText), facts);
  assert.deepEqual(read().failure, {
    errorClass: "Error", errorCode: null,
    jobs: [
      { operation: "renew", status: "failed", attempts: 1, dispatches: 1, seconds: 151, failure: {
        status: "failed", errorCode: "AGENT_RESULT_FAILED", rejectionReason: null, failureClass: "acme-order",
        evidence: [{ type: "validation.failed", step: "acme", exitCode: 1 }],
      } },
      { operation: null, status: null, attempts: null, dispatches: 0, seconds: 3, failure: null },
      { operation: "renew", status: "failed", attempts: 1, dispatches: 1, seconds: 42, failure: {
        status: "failed", errorCode: "AGENT_RESULT_FAILED", rejectionReason: null, failureClass: "iis-bind", evidence: [],
      }, iis: { code: "VERIFY_FAILED", rolledBack: true } },
    ],
    acme: { available: true, beforeCount: 0, afterCount: 1, newCount: 1, completedCount: 1, acmeHints: ["dns-lock"], delegatedExitCodes: [1] },
  });
  assert.equal(readText().includes(privateText), false);
});

test("a failed journey keeps its original error when its jobs cannot be read", async (t) => {
  const { readFailureFacts } = require("../e2e/windows-adoption-retention-journey");
  const { checkpoint, read } = fixture(t);
  checkpoint.fail(new TypeError("private"), await readFailureFacts({ query: async () => { throw new Error("private"); } }, "workspace"));
  assert.deepEqual(read().failure, { errorClass: "TypeError", errorCode: null });
});

test("adoption observes only new DNS proxy traffic and distinguishes missing counters", () => {
  const { observeDnsWindow } = require("../e2e/windows-adoption-retention-journey");
  let count = 7;
  const observed = observeDnsWindow(() => count);
  assert.equal(observed(), false);
  count++;
  assert.equal(observed(), true);
  count = 1;
  assert.equal(observed(), null);
  assert.equal(observeDnsWindow(undefined)(), null);
  assert.equal(observeDnsWindow(() => { throw new Error("private"); })(), null);
});

test("only a running renewal with DNS traffic and one successful client can await completion", () => {
  const { canAwaitCompletion } = require("../e2e/windows-adoption-retention-journey");
  const receipt = { available: true, newCount: 1, completedCount: 1, delegatedExitCodes: [0] };
  assert.equal(canAwaitCompletion("running", true, receipt), true);
  for (const status of ["failed","succeeded","claimed",null]) {
    assert.equal(canAwaitCompletion(status, true, receipt), false);
  }
  for (const observed of [null,false]) {
    assert.equal(canAwaitCompletion("running", observed, receipt), false);
  }
  for (const patch of [{available:false},{newCount:2},{completedCount:0},{delegatedExitCodes:[1]},{delegatedExitCodes:[0,1]}]) {
    assert.equal(canAwaitCompletion("running", true, {...receipt,...patch}), false);
  }
});

test("adoption timeout receipt exposes only allowlisted facts", () => {
  const { adoptionTimeoutReceipt } = require("../e2e/windows-adoption-retention-journey");
  assert.deepEqual(adoptionTimeoutReceipt("running", false), { lastJobStatus: "running", dnsProxyRequestObserved: false });
  assert.deepEqual(adoptionTimeoutReceipt("synthetic-private", "synthetic-private"), { lastJobStatus: null, dnsProxyRequestObserved: null });
});

test("adoption ACME exit code is bounded and claim scoped", async () => {
  const { readRenewalFailure } = require("../e2e/windows-adoption-retention-journey");
  const rows = [[{status:"failed",claim_id:"claim",error_code:"AGENT_RESULT_FAILED",failure_class:"acme-order"}], [
    {evidence_type:"validation.failed",step:"acme",exit_code:"7"},
    {evidence_type:"validation.failed",step:"acme",exit_code:"999"},
    {evidence_type:"validation.failed",step:"acme",exit_code:"private"},
    {evidence_type:"deployment.checked",step:"verify",exit_code:"7"},
  ]];
  const receipt = await readRenewalFailure({query:async()=>({rows:rows.shift()})}, "workspace", "job");
  assert.equal(receipt.evidence[0].exitCode, 7);
  for (const row of receipt.evidence.slice(1)) assert.equal(Object.hasOwn(row, "exitCode"), false);
  assert.doesNotMatch(JSON.stringify(receipt), /private/);
});


test("adoption wrapper receipt aggregates are bounded and restricted to the run window", () => {
  const { snapshotWrapperReceipts, summarizeWrapperReceipts } = require("../e2e/windows-adoption-retention-journey");
  const runId = "a".repeat(32), files = {};
  const io = { readdirSync: () => Object.keys(files), lstatSync: file => ({ isFile: () => true, isSymbolicLink: () => false, size: files[require("node:path").basename(file)].length }), readFileSync: file => files[require("node:path").basename(file)] };
  files["1-a.json"] = JSON.stringify({schemaVersion:1,platform:"win32",runId,delegatedExit:0});
  const before = snapshotWrapperReceipts("safe",runId,io);
  files["2-b.json"] = JSON.stringify({schemaVersion:1,platform:"win32",runId,delegatedExit:7,private:"SECRET"});
  files["3-c.json"] = JSON.stringify({schemaVersion:1,platform:"win32",runId,delegatedExit:null});
  files["4-d.json"] = JSON.stringify({schemaVersion:1,platform:"win32",runId:"b".repeat(32),delegatedExit:3});
  const after = snapshotWrapperReceipts("safe",runId,io), result = summarizeWrapperReceipts(before,after);
  assert.deepEqual(result,{available:true,beforeCount:1,afterCount:3,newCount:2,completedCount:1,delegatedExitCodes:[7]});
  assert.doesNotMatch(JSON.stringify(result),/SECRET/);
  files["2-b.json"] = JSON.stringify({schemaVersion:1,platform:"win32",runId,delegatedExit:1,acmeHints:["signature","SECRET","account","signature"]});
  const classified = summarizeWrapperReceipts(before,snapshotWrapperReceipts("safe",runId,io));
  assert.deepEqual(classified.acmeHints,["account","signature"]);
  assert.doesNotMatch(JSON.stringify(classified),/SECRET/);
  assert.deepEqual(summarizeWrapperReceipts(null,after),{available:false});
  files["5-e.json"] = "{incomplete";
  assert.equal(snapshotWrapperReceipts("safe",runId,io),null);
  files["5-e.json"] = JSON.stringify({schemaVersion:1,platform:"win32",runId,delegatedExit:9999});
  assert.equal(summarizeWrapperReceipts(before,snapshotWrapperReceipts("safe",runId,io)).completedCount,1);
});


test("named scenarios propagate the original child failure and return successful results", async () => {
  const { runNamedScenario } = require("../e2e/helpers/certops-windows-native-checkpoint");
  const context = { async test(_name, work) { try { await work(); } catch {} } };
  const original = new Error("synthetic child failure");
  await assert.rejects(runNamedScenario(context, "failure", async () => { throw original; }), error => error === original);
  const result = {};
  assert.equal(await runNamedScenario(context, "success", async () => result), result);
});

test("each scenario is declared by the test file that the report verification accepts", () => {
  // Node.js reports the file that calls test(), and the verification refuses
  // any other name than this test file.
  const source = fs.readFileSync(path.join(__dirname, "../e2e/certops-agent-e2e.test.js"), "utf8");
  assert.match(source, /const scenarios = \{ test: \(name, run\) => t\.test\(name, run\) \};/);
  assert.match(source, /\.runNamedScenario\(scenarios, name, work\)/);
});
