"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash, generateKeyPairSync } = require("node:crypto");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createRequire } = require("node:module");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");
const { verifyCompletedReceiverReceipt } = require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");
const { storeCalibrationDatabaseSha256 } = require("../infra/certops-adcs/store-calibration-issuance-check.cjs");
const { isFailurePhase } = require("../infra/certops-adcs/store-cng-receipt-diagnostic.cjs");
const { validateWorkflow } = require("./certops-workflow-security.js");

const digest = value => createHash("sha256").update(value).digest("hex");
const now = Date.now();
const prepared = {
  prepareRunId: "42", prepareAttempt: "1", registrationDigest: "1".repeat(64), preparationDigest: "2".repeat(64),
  custodyDigest: "3".repeat(64), resourceGroup: "tt-certops-42-1", memberVmId: "7d7ff23a-03a6-4e62-9e6e-fb6af7d88f6d",
  expiresAt: new Date(now + 10000).toISOString(),
};
const commit = "a".repeat(40);
const approval = { runId: "43", attempt: "1", reviewer: "tokentimerch", manifestSha256: "4".repeat(64) };
const receiver = {
  workflowCommit: commit, scope: "store-private-media-receiver-infrastructure", calibrationApproval: approval,
  prepareRunId: prepared.prepareRunId, prepareAttempt: prepared.prepareAttempt, registrationSha256: prepared.registrationDigest,
  preparationSha256: prepared.preparationDigest, mediaReceiptSha256: prepared.custodyDigest, resourceGroup: prepared.resourceGroup,
  memberVmId: prepared.memberVmId, expiresAt: prepared.expiresAt, receiverReaderGranted: false, mediaTransferred: false,
  qualificationPassed: false, blobHostname: "ttstoreabcdefghijklm.blob.core.windows.net", endpointPrivateAddress: "10.64.0.7",
  memberPrincipalSha256: "5".repeat(64),
};

function verify(receipt, expectedDigest, at = now) {
  const raw = Buffer.from(JSON.stringify(receipt));
  return verifyCompletedReceiverReceipt(raw, expectedDigest ?? digest(raw), prepared, approval, commit, at);
}

test("binds the completed receiver bytes to the live original preparation and explicit approval", () => {
  assert.deepEqual(verify(receiver), receiver);
  assert.throws(() => verify(receiver, "f".repeat(64)), /receipt bytes changed/);
  assert.throws(() => verify(receiver, undefined, now + 10001), /lease expired/);
  assert.throws(() => verify({ ...receiver, calibrationApproval: { ...approval, runId: "44" } }), /approval differs/);
  for (const changed of [{ prepareAttempt: "2" }, { resourceGroup: "tt-certops-43-1" }, { memberVmId: "other" },
    { mediaReceiptSha256: "6".repeat(64) }, { endpointPrivateAddress: "10.64.0.5" }, { qualificationPassed: true }]) {
    assert.throws(() => verify({ ...receiver, ...changed }));
  }
});

test("continuation only admits a separate protected dispatch with its sanitized output", () => {
  const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
  const name = "certops-adcs-store-calibration.yml";
  const workflow = yaml.load(fs.readFileSync(path.join(__dirname, "../.github/workflows", name), "utf8"));
  assert.deepEqual(validateWorkflow(workflow, name), []);
  for (const change of [candidate => { candidate.on.workflow_run = {}; }, candidate => { delete candidate.jobs.calibration.environment; },
    candidate => { candidate.jobs.calibration.steps[2].run = "echo unreviewed"; },
    candidate => { candidate.jobs.calibration.steps[3].with.path = "**"; }]) {
    const candidate = structuredClone(workflow);
    change(candidate);
    assert.ok(validateWorkflow(candidate, name).length > 0);
  }
});

const infra = path.join(__dirname, "../infra/certops-adcs");
const source = name => fs.readFileSync(path.join(infra, name), "utf8").replace(/\r\n/g, "\n");

test("member refusal exposes only a known phase through the guest and continuation", () => {
  const entry = "run-store-calibration-member.cjs";
  const child = spawnSync(process.execPath, [path.join(infra, entry)], {
    encoding: "utf8", timeout: 10000, env: { ...process.env, CERTOPS_ADCS_DISPOSABLE_LAB: "0" },
  });
  assert.equal(child.status, 1);
  assert.equal(child.stdout, "CERTOPS_STORE_MEMBER_EXECUTION_FAILED=pre-admission\n");
  assert.equal(child.stderr, "");

  const table = source("store-cng-receipt-diagnostic.cjs").match(/const FAILURE_PHASES = new Set\(\[([\s\S]+?)\]\);/)[1];
  const phases = Array.from(table.matchAll(/"([a-z-]+)"/g), match => match[1]);
  const guest = source("stage-store-calibration-member.ps1");
  const continuation = source("run-store-calibration-continuation.ps1");
  assert.deepEqual(guest.match(/\\ACERTOPS_STORE_MEMBER_EXECUTION_FAILED=\(([a-z-|]+)\)\\z/)[1].split("|"), phases);
  assert.deepEqual(continuation.match(/\$phase -cnotmatch '\\A\(\?:([a-z-|]+)\)\\z'/)[1].split("|"), [...phases, "unavailable"]);
});

test("the default member entry retains a private CNG tail and prints only the allowlisted failure", async () => {
  const entry = "run-store-calibration-member.cjs";
  const root = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration";
  const run = path.win32.join(root, "run-" + "1".repeat(32));
  const cli = [path.win32.join(run, "continuation.json"), root, path.win32.join(run, "media")];
  const privateDetail = "fixture private credential and raw audit XML";
  const rawDigest = digest(privateDetail);
  const vmId = prepared.memberVmId;
  const files = new Map([
    [cli[0], JSON.stringify({ prepared: { ...prepared, expiresAt: new Date(Date.now() + 60_000).toISOString() },
      approval, caVmId: vmId })],
    [path.win32.join(root, "controller.json"), '{"controllerBinding":{}}'],
    [path.win32.join(root, "controller.pem"), "certificate fixture"],
    [path.win32.join(root, "ca-channel.json"), JSON.stringify({ caVmId: vmId })],
  ]);
  for (const custodyAvailable of [true, false]) {
    let stdout = "";
    let retained;
    let released = false;
    const process = { platform: "win32", env: { CERTOPS_ADCS_DISPOSABLE_LAB: "1" },
      stdout: { write(line) { stdout += line; } }, stderr: { write() { assert.fail("Private member output"); } } };
    const stubs = {
      "node:path": path.win32,
      "node:fs": { existsSync: () => true, realpathSync: name => name, readFileSync: name => files.get(name),
        lstatSync: name => ({ isFile: () => files.has(name), nlink: 1, size: files.get(name).length }) },
      "./store-calibration-admission.cjs": { readCalibrationTransfer: () => ({}) },
      "./store-calibration-issuance-https.cjs": { openStoreCalibrationIssuanceHttpsClient: () => {} },
      "./store-calibration-ca-winrm.cjs": { openStoreCalibrationCaWinRmReader: async () => ({
        async release() { released = true; },
      }) },
      "./store-calibration-member.cjs": { runAdmittedStoreCalibration: options =>
        options.openNative({ binding: { observationRunId: "2".repeat(32) }, mediaSourceCommit: "f".repeat(40) }) },
      [path.win32.join(root, "store-calibration-runtime.cjs")]: { async openStoreCalibrationRuntime(options) {
        assert.equal(options.sourceCommit, "f".repeat(40));
        options.registerDiagnosticRetention(async snapshot => {
          assert.ok(released);
          assert.equal(stdout, "");
          if (!custodyAvailable) throw new Error(privateDetail);
          retained = snapshot;
        });
        options.diagnostic.track("write", rawDigest)("flush-failed");
        options.reportPhase("audit-readers", "cng", "receipt-flush-no-response");
        options.reportPhase(privateDetail);
        throw new Error(privateDetail);
      } },
    };
    const load = createRequire(path.join(infra, entry));
    await runInNewContext(source(entry) + "\nrun(cli);", { cli, process, __dirname: root, module: {}, AbortSignal,
      require: name => stubs[name] ?? load(name) });
    assert.equal(process.exitCode, 1);
    assert.equal(stdout, "CERTOPS_STORE_MEMBER_EXECUTION_FAILED=audit-readers:cng:receipt-flush-no-response\n");
    if (custodyAvailable) {
      assert.equal(retained.phase, "audit-readers");
      assert.equal(retained.events[0].step, "flush-failed");
      assert.ok(!JSON.stringify(retained).includes(rawDigest) && !JSON.stringify(retained).includes(privateDetail));
    } else assert.equal(retained, undefined);
  }
});

test("audit failure detail stays restricted to a known reader and startup step", async () => {
  const entry = source("run-store-calibration-member.cjs");
  const phaseTables = entry.slice(entry.indexOf("const ETW_FAILURE_STEPS"), entry.indexOf("function readRegular"));
  const reporter = entry.slice(entry.indexOf("function run(args)"), entry.indexOf("if (require.main === module)"));
  const steps = Array.from(phaseTables.split("const AUDIT_FAILURE_STEPS =")[1].matchAll(/"([a-z-]+)"/g), match => match[1]);
  const guest = source("stage-store-calibration-member.ps1");
  const continuation = source("run-store-calibration-continuation.ps1");
  assert.deepEqual(guest.match(/audit-readers:\(\(\?:cng\|security\):\(\?:([a-z-|]+)\)\)\\z/)[1].split("|"), steps);
  assert.deepEqual(continuation.match(/\\A\(\?:cng\|security\):\(\?:([a-z-|]+)\)\\z/)[1].split("|"), steps);
  assert.match(continuation, /\$receipt\['nativeFailurePhase'\] -cne 'audit-readers'/);

  const prefix = "CERTOPS_STORE_MEMBER_EXECUTION_FAILED=";
  const cases = [
    [[["audit-readers", "cng", "reader-ready"]], "audit-readers:cng:reader-ready"],
    [[["audit-readers", "security", "receipt-readback"]], "audit-readers:security:receipt-readback"],
    ...steps.filter(step => step.startsWith("receipt-flush-")).map(step =>
      [[["audit-readers", "cng", step]], "audit-readers:cng:" + step]),
    ...steps.filter(step => step.startsWith("startup-")).map(step =>
      [[["audit-readers", "security", step]], "audit-readers:security:" + step]),
    [[["audit-readers", "other", "reader-ready"]], "audit-readers"],
    [[["audit-readers", "cng", "reader-ready\nfixture-private-detail"]], "audit-readers"],
    [[["audit-readers", "security", "startup-child-stderr\nfixture-private-detail"]], "audit-readers"],
    [[["audit-readers", "cng", "receipt-flush-http-status\nfixture-private-detail"]], "audit-readers"],
    [[["audit-readers", "cng", "reader-ready"], ["etw"]], "etw"],
  ];
  for (const [phases, expected] of cases) {
    let stdout = "";
    const process = { argv: [], stdout: { write(chunk) { stdout += chunk; } } };
    await runInNewContext(phaseTables + reporter + "run([]);", {
      isFailurePhase, process,
      async main(_, report) {
        for (const phase of phases) report(...phase);
        throw new Error("fixture-private-detail");
      },
    });
    assert.equal(stdout, prefix + expected + "\n");
    assert.equal(process.exitCode, 1);
  }
});

test("ETW failure details stay within the known startup steps at each boundary", async () => {
  const entry = source("run-store-calibration-member.cjs");
  const phaseTables = entry.slice(entry.indexOf("const ETW_FAILURE_STEPS"), entry.indexOf("function readRegular"));
  const reporter = entry.slice(entry.indexOf("function run(args)"), entry.indexOf("if (require.main === module)"));
  const steps = Array.from(phaseTables.match(/const ETW_FAILURE_STEPS = new Set\(\[([\s\S]+?)\]\);/)[1]
    .matchAll(/"([a-z-]+)"/g), match => match[1]);
  const guest = source("stage-store-calibration-member.ps1");
  const continuation = source("run-store-calibration-continuation.ps1");
  assert.deepEqual(guest.match(/=etw:\(([a-z-|]+)\)\\z/)[1].split("|"), steps);
  assert.deepEqual(continuation.match(/\$step -cnotmatch '\\A\(\?:(role-config\|[a-z-|]+)\)\\z'/)[1].split("|"), steps);
  assert.match(continuation, /\$receipt\['nativeFailurePhase'\] -cne 'etw'/);

  const cases = [
    ...steps.map(step => [[["etw", null, step]], "etw:" + step]),
    [[["etw", null, "actor-ready\nfixture-private-detail"]], "etw"],
    [[["etw", "cng", "bind-loss"]], "etw"],
    [[["audit-readers", "cng", "bind-loss"]], "audit-readers"],
    [[["etw", null, "actor-pipes"], ["installation"]], "installation"],
    [[["etw", null, "actor-pipes"], ["etw"]], "etw"],
  ];
  for (const [phases, expected] of cases) {
    let stdout = "";
    const process = { argv: [], stdout: { write(chunk) { stdout += chunk; } } };
    await runInNewContext(phaseTables + reporter + "run([]);", {
      isFailurePhase, process,
      async main(_, report) {
        for (const phase of phases) report(...phase);
        throw new Error("fixture-private-detail");
      },
    });
    assert.equal(stdout, "CERTOPS_STORE_MEMBER_EXECUTION_FAILED=" + expected + "\n");
    assert.equal(process.exitCode, 1);
  }

  const actor = source("store-calibration-etw-actor.cjs");
  assert.match(actor, /reportStep\("file-guard"\);\s+const files = await holdStoreNativeReaderFiles/);
  assert.match(actor, /reportStep\("actor-spawn"\);[\s\S]+child = spawn\(program.path,/);
  assert.match(actor, /reportStep\("actor-config"\);\s+await beforeAbort\(startup, \(\) => writeFrame\(child.stdin,/);
  assert.match(actor, /reportStep\("actor-ready"\);\s+const ready = await actor.read\(startup\)/);
  assert.match(actor, /reportStep\("actor-pipes"\);[\s\S]+createConnection\(endpoint\)/);
  assert.match(source("store-calibration-runtime.cjs"), /reportEtwStep\("bind-loss"\);\s+await etwActor.bindLossReader/);
});

test("PowerShell forwards only allowed audit, ETW and installation steps on a failed native member result", { skip: process.platform !== "win32" }, () => {
  const guest = source("stage-store-calibration-member.ps1");
  const continuation = source("run-store-calibration-continuation.ps1");
  const guestValidation = guest.slice(guest.indexOf("  if ($nativeExitCode -ne 0"), guest.indexOf("  $result.Remove('nativeFailurePhase')"));
  const receiptValidation = continuation.slice(continuation.indexOf("    if ($guestResult.ContainsKey('nativeFailurePhase'))"),
    continuation.indexOf("    if ($terminal.state -ceq 'Succeeded' -and $terminal.exitCode"));
  assert.ok(guestValidation.length > 0 && receiptValidation.length > 0);
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$cases = [Console]::ReadLine() | ConvertFrom-Json -AsHashtable",
    "$checked = foreach ($fixture in $cases) {",
    "  $result = @{nativeFailurePhase='unavailable'}",
    "  $native = @($fixture.line)",
    "  $nativeExitCode = 1",
    "  try {",
    guestValidation,
    "  } catch { if ($_.Exception.Message -cne 'Original member execution failed') { throw } }",
    "  $guestResult = @{stage='native-runtime'} + $result",
    "  foreach ($item in $fixture.overrides.GetEnumerator()) { $guestResult[$item.Key] = $item.Value }",
    "  $terminal = @{state=$fixture.state}",
    "  $receipt = @{}",
    "  $accepted = $true",
    "  try {",
    receiptValidation,
    "  } catch { $accepted = $false }",
    "  $summary = @{accepted=$accepted; phase=$receipt['nativeFailurePhase']; step=$receipt['nativeEtwFailureStep']}",
    "  if ($fixture.audit) { $summary.step = $receipt['nativeAuditFailureStep'] }",
    "  if ($fixture.installation) {",
    "    $summary.step = $receipt['nativeInstallationFailureStep']",
    "    $summary.rollback = $receipt['nativeInstallationRollbackFailureStep']",
    "  }",
    "  $summary",
    "}",
    "ConvertTo-Json -InputObject @($checked) -Compress",
  ].join("\n");
  const testCase = (detail, overrides = {}, state = "Failed") =>
    ({ line: "CERTOPS_STORE_MEMBER_EXECUTION_FAILED=" + detail, overrides, state });
  const cases = [
    testCase("etw:actor-spawn"), testCase("etw:actor-config"), testCase("etw:actor-pipes"),
    testCase("etw:bind-loss"), testCase("etw:process-trace-ready"),
    testCase("etw"), testCase("etw:actor-ready\nfixture-private-detail"),
    testCase("etw:bind-loss-sid"), testCase("etw:bind-loss-ack"), testCase("etw:bind-loss-timeout"),
    testCase("etw:bind-loss-reader-ended"),
    testCase("etw:bind-loss-reader-peer-evt-next"),
    testCase("etw:bind-loss-reader-peer-evt-next-stale"),
    testCase("etw:bind-loss-reader-peer-evt-next-incomplete-result"),
    testCase("etw:bind-loss-reader-ack-write"),
    testCase("etw", { nativeEtwFailureStep: "unknown" }),
    testCase("etw", { nativeEtwFailureStep: ["actor-pipes"] }),
    testCase("etw", { nativeEtwFailureStep: "actor-pipes\nfixture-private-detail" }),
    testCase("etw", { nativeEtwFailureStep: "ACTOR-PIPES" }),
    testCase("audit-readers:cng:role-key", { nativeEtwFailureStep: "actor-pipes" }),
    testCase("etw:actor-pipes", { stage: "staged-media" }),
    testCase("etw:actor-pipes", {}, "Succeeded"),
    testCase("etw", { nativeEtwFailureStep: "bind-loss-reader-peer-private-detail" }),
    testCase("etw", { nativeEtwFailureStep: "bind-loss-reader-peer-evt-next-private-detail" }),
  ];
  const installationCases = [
    testCase("installation:guard-held"),
    testCase("installation:scm-before"),
    testCase("installation:invoke:drain"),
    testCase("installation:prepared:read-after"),
    testCase("installation:publication"),
    testCase("installation:publication:fixture-private-detail"),
    testCase("installation:SCM-BEFORE"),
    testCase("installation:scm-before\nfixture-private-detail"),
    testCase("installation", { nativeInstallationFailureStep: ["scm-before"] }),
    testCase("etw", { nativeInstallationFailureStep: "scm-before" }),
    testCase("installation:prepare", { nativeInstallationRollbackFailureStep: "drain" }),
    testCase("installation:scm-before:drain"),
    testCase("installation:invoke", { nativeInstallationRollbackFailureStep: ["drain"] }),
    testCase("installation:invoke", { nativeInstallationRollbackFailureStep: "drain\nfixture-private-detail" }),
    testCase("installation:prepared", {}, "Succeeded"),
    testCase("installation:publication", { stage: "staged-media" }),
  ].map(fixture => ({ ...fixture, installation: true }));
  const auditCases = [
    testCase("audit-readers:cng:receipt-flush-http-status"),
    testCase("audit-readers:security:receipt-flush-no-response"),
    testCase("audit-readers:cng:receipt-flush-http-status\nfixture-private-detail"),
    testCase("audit-readers", { nativeAuditFailureStep: "cng:receipt-flush-file-sync" }),
    testCase("audit-readers", { nativeAuditFailureStep: ["cng:receipt-flush-window"] }),
    testCase("audit-readers:cng:receipt-flush-window", {}, "Succeeded"),
  ].map(fixture => ({ ...fixture, audit: true }));
  const result = spawnSync("pwsh.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(script, "utf16le").toString("base64")], {
    input: JSON.stringify([...cases, ...installationCases, ...auditCases]) + "\n", encoding: "utf8", timeout: 15000,
  });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  const observed = JSON.parse(result.stdout);
  assert.deepEqual(observed.slice(0, 15), [
    { accepted: true, phase: "etw", step: "actor-spawn" },
    { accepted: true, phase: "etw", step: "actor-config" },
    { accepted: true, phase: "etw", step: "actor-pipes" },
    { accepted: true, phase: "etw", step: "bind-loss" },
    { accepted: true, phase: "etw", step: "process-trace-ready" },
    { accepted: true, phase: "etw", step: null },
    { accepted: true, phase: "unavailable", step: null },
    { accepted: true, phase: "etw", step: "bind-loss-sid" },
    { accepted: true, phase: "etw", step: "bind-loss-ack" },
    { accepted: true, phase: "etw", step: "bind-loss-timeout" },
    { accepted: true, phase: "etw", step: "bind-loss-reader-ended" },
    { accepted: true, phase: "etw", step: "bind-loss-reader-peer-evt-next" },
    { accepted: true, phase: "etw", step: "bind-loss-reader-peer-evt-next-stale" },
    { accepted: true, phase: "etw", step: "bind-loss-reader-peer-evt-next-incomplete-result" },
    { accepted: true, phase: "etw", step: "bind-loss-reader-ack-write" },
  ]);
  assert.ok(observed.slice(15, cases.length).every(row => !row.accepted && row.step === null));
  const auditStart = cases.length + installationCases.length;
  const installation = observed.slice(cases.length, auditStart);
  assert.deepEqual(installation.slice(0, 5), [
    { accepted: true, phase: "installation", step: "guard-held", rollback: null },
    { accepted: true, phase: "installation", step: "scm-before", rollback: null },
    { accepted: true, phase: "installation", step: "invoke", rollback: "drain" },
    { accepted: true, phase: "installation", step: "prepared", rollback: "read-after" },
    { accepted: true, phase: "installation", step: "publication", rollback: null },
  ]);
  assert.ok(installation.slice(5, 8).every(row => row.accepted && row.phase === "unavailable" && row.step === null && row.rollback === null));
  assert.ok(installation.slice(8).every(row => !row.accepted && row.rollback === null));
  const audit = observed.slice(auditStart);
  assert.deepEqual(audit.slice(0, 3), [
    { accepted: true, phase: "audit-readers", step: "cng:receipt-flush-http-status" },
    { accepted: true, phase: "audit-readers", step: "security:receipt-flush-no-response" },
    { accepted: true, phase: "unavailable", step: null },
  ]);
  assert.ok(audit.slice(3).every(row => !row.accepted && row.step === null));
  assert.doesNotMatch(result.stdout, /fixture-private-detail/);
});

test("member enables process command-line auditing only after media staging and verifies restoration", () => {
  const guest = source("stage-store-calibration-member.ps1");
  const continuation = source("run-store-calibration-continuation.ps1");
  assert.match(guest, /Scoped sealed media staging failed[\s\S]+Enable-StoreCalibrationProcessAudit[\s\S]+run-store-calibration-member\.cjs/);
  assert.match(guest, /finally \{\s+try \{\s+if \(\$auditPolicy\) \{\s+Restore-StoreCalibrationProcessAudit[\s\S]+\$result\.commandLineAuditRestored = \$true/);
  assert.match(continuation, /\$receipt\.commandLineAuditRestored -ceq \$true[\s\S]+\$receipt\.qualificationPassed = \$true/);
});

test("process audit helper restores the prior registry state and preserves other settings", {
  skip: process.platform !== "win32",
}, () => {
  const script = String.raw`
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. './infra/certops-adcs/store-calibration-process-audit.ps1'
$dword = [Microsoft.Win32.RegistryValueKind]::DWord
$name = 'ProcessCreationIncludeCmdLine_Enabled'
$root = [Microsoft.Win32.Registry]::CurrentUser
$fixture = 'TokenTimer-ProcessAudit-Test-' + [guid]::NewGuid().ToString('N')
$parent = $root.CreateSubKey($fixture,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,[Microsoft.Win32.RegistryOptions]::Volatile)
try {
  $state = Enable-StoreCalibrationProcessAudit $parent
  if ($state.Key.GetValue($name) -ne 1) { throw 'The missing setting was not enabled' }
  Restore-StoreCalibrationProcessAudit $state
  if ($parent.OpenSubKey('Audit')) { throw 'The initially missing key remains' }

  $key = $parent.CreateSubKey('Audit',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,[Microsoft.Win32.RegistryOptions]::Volatile)
  try {
    $key.SetValue('OtherSetting',17,$dword)
    foreach ($prior in $null,0,1) {
      if ($null -eq $prior) { $key.DeleteValue($name,$false) }
      else { $key.SetValue($name,$prior,$dword) }
      $state = Enable-StoreCalibrationProcessAudit $parent
      if ($key.GetValueKind($name) -ne $dword -or $key.GetValue($name) -ne 1) { throw 'Unexpected enabled state' }
      Restore-StoreCalibrationProcessAudit $state
      if ($key.GetValue($name) -ne $prior -or $key.GetValue('OtherSetting') -ne 17) { throw 'Unexpected restored state' }
    }
    $key.SetValue($name,'1',[Microsoft.Win32.RegistryValueKind]::String)
    $refused = $false
    try { $null = Enable-StoreCalibrationProcessAudit $parent } catch { $refused = $true }
    if (!$refused -or $key.GetValueKind($name) -ne [Microsoft.Win32.RegistryValueKind]::String) {
      throw 'Unexpected original setting was changed'
    }
    $key.DeleteValue($name)
    $state = Enable-StoreCalibrationProcessAudit $parent
    $key.SetValue($name,0,$dword)
    $refused = $false
    try { Restore-StoreCalibrationProcessAudit $state } catch { $refused = $true }
    if (!$refused -or $key.GetValue($name) -ne 0) { throw 'Concurrent setting change was lost' }
  } finally { $key.Dispose() }
  $parent.DeleteSubKey('Audit')
} finally {
  $parent.Dispose()
  $root.DeleteSubKeyTree($fixture)
}
`;
  const command = Buffer.from(script, "utf16le").toString("base64");
  const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", command], {
    cwd: path.resolve(infra, "../.."), encoding: "utf8", timeout: 15000,
  });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  assert.equal(result.stderr.trim(), "");
});

function platformBash() {
  if (process.platform !== "win32") return "/bin/bash";
  const git = spawnSync("git", ["--exec-path"], { encoding: "utf8" });
  assert.equal(git.status, 0);
  return path.resolve(git.stdout.trim(), "../../../bin/bash.exe");
}

test("both controller archives load their complete isolated source trees", () => {
  const root = path.resolve(infra, "../..");
  const work = fs.mkdtempSync(path.join(root, ".store-controller-test-"));
  const sha = "a".repeat(40);
  const python = process.platform === "win32" ? "python" : "python3";
  const create = `
import pathlib, sys, zipfile
root, work, sha = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
with zipfile.ZipFile(work / "source.zip", "w") as archive:
    for directory in ("infra/certops-adcs", "scripts"):
        for file in (root / directory).iterdir():
            if file.is_file() and file.suffix in (".cjs", ".js", ".json"):
                archive.write(file, f"tokentimer-core-{sha}/{directory}/{file.name}")
    name = "tests/e2e/helpers/certops-windows-installed-paths.js"
    archive.write(root / name, f"tokentimer-core-{sha}/{name}")
`;
  try {
    const built = spawnSync(python, ["-c", create, root, work, sha], { encoding: "utf8", timeout: 30000 });
    assert.equal(built.status, 0, built.stderr || built.error?.message);
    const role = source("store-calibration-controller-role.sh");
    const blocks = [...role.matchAll(/python3 - "\$work" "\$source_sha" <<'PY'\r?\n([\s\S]*?)\r?\nPY/g)];
    assert.equal(blocks.length, 2);
    for (const [index, block] of blocks.entries()) {
      const extracted = spawnSync(python, ["-c", block[1], work, sha], { encoding: "utf8", timeout: 30000 });
      assert.equal(extracted.status, 0, extracted.stderr || extracted.error?.message);
      const entry = index === 0 ? "run-store-acme-retention-controller.cjs" : "run-store-calibration-controller.cjs";
      const loaded = spawnSync(process.execPath, ["-e", "require(process.argv[1])",
        path.join(work, "source", "infra", "certops-adcs", entry)], { encoding: "utf8", timeout: 10000 });
      assert.equal(loaded.status, 0, loaded.stderr || loaded.error?.message);
      fs.rmSync(path.join(work, "source"), { recursive: true, force: true });
    }
  } finally { fs.rmSync(work, { recursive: true, force: true, maxRetries: 4 }); }
});

test("controller prepares missing evidence parent and refuses an existing attempt", () => {
  const bash = platformBash();
  const role = source("store-calibration-controller-role.sh");
  let setup = role.slice(role.indexOf('evidence="$role/evidence"'), role.indexOf("# The DB role file"));
  const createAttempt = role.match(/^mkdir -m 700 -- "\$mount"$/m)[0];
  // Git Bash cannot apply Linux modes to an NTFS fixture. An external awk | sort
  // pipeline can also block until spawnSync times out, and status null is not
  // the directory-mode refusal.
  const mkdir = process.platform === "win32"
    ? 'mkdir() { [[ "$1" == -m && "$2" == 700 && "$3" == -- ]] && command mkdir -- "$4"; }' : "";
  const windowsEnvNames = process.platform === "win32" ? [
    "fixture_sorted_env_names() {",
    "  local line name i j tmp",
    "  local -a names=()",
    "  while IFS= read -r line || [[ -n \"$line\" ]]; do",
    "    [[ \"$line\" == *=* ]] || return 1",
    "    name=\"${line%%=*}\"",
    "    [[ \"$name\" =~ ^DB_(HOST|PORT|NAME|USER|PASSWORD)$ ]] || return 1",
    "    names+=(\"$name\")",
    "  done < \"$1\"",
    "  for ((i = 1; i < ${#names[@]}; i++)); do",
    "    tmp=\"${names[i]}\"",
    "    j=$i",
    "    while (( j > 0 )) && [[ \"${names[j-1]}\" > \"$tmp\" ]]; do",
    "      names[j]=\"${names[j-1]}\"",
    "      j=$((j - 1))",
    "    done",
    "    names[j]=\"$tmp\"",
    "  done",
    "  ((${#names[@]})) || return 1",
    "  printf '%s\\n' \"${names[@]}\"",
    "}",
  ].join("\n") : "";
  if (process.platform === "win32") {
    const replaced = setup.replace(/^env_names="\$\(awk .* \| sort\)"$/m, () =>
      'env_names="$(fixture_sorted_env_names "$role/issuance-db.env")"');
    assert.notEqual(replaced, setup);
    setup = replaced;
  }
  // Use the stock creation logic with synthetic ownership for the local user.
  const script = `set -euo pipefail
role="$(pwd -P)"
manifest=fixture
stat() { printf '%s\\n' "$FIXTURE_MODE_OWNER"; }
realpath() { (cd -- "$3" && pwd -P); }
${mkdir}
${windowsEnvNames}
${setup}
${createAttempt}
`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "store-evidence-parent-"));
  try {
    fs.writeFileSync(path.join(dir, "issuance-db.env"), "DB_HOST=a\nDB_NAME=b\nDB_PASSWORD=c\nDB_PORT=d\nDB_USER=e\n");
    const run = (modeOwner) => {
      const env = { ...process.env, FIXTURE_MODE_OWNER: modeOwner };
      delete env.BASH_ENV;
      delete env.ENV;
      const started = process.hrtime.bigint();
      const result = spawnSync(bash, ["--noprofile", "--norc", "-s"], {
        cwd: dir, input: script, encoding: "utf8", timeout: 10000, env,
      });
      result.durationMs = Number(process.hrtime.bigint() - started) / 1e6;
      return result;
    };
    const assertObservedStatus = (result, expected) => {
      const detail = `status=${String(result.status)} error.code=${result.error?.code ?? ""} signal=${result.signal ?? ""} durationMs=${result.durationMs.toFixed(1)} stderr=${result.stderr ?? ""}`;
      assert.equal(result.error ?? null, null, detail);
      assert.equal(result.signal ?? null, null, detail);
      assert.equal(result.status, expected, detail);
    };
    assertObservedStatus(run("755:0"), 1);
    assert.equal(fs.existsSync(path.join(dir, "evidence")), false);
    const first = run("700:0");
    assertObservedStatus(first, 0);
    if (process.platform !== "win32") assert.equal(fs.statSync(path.join(dir, "evidence")).mode & 0o777, 0o700);
    const attempt = path.join(dir, "evidence", "fixture");
    fs.writeFileSync(path.join(attempt, "kept"), "original");
    assertObservedStatus(run("700:0"), 1);
    assert.equal(fs.readFileSync(path.join(attempt, "kept"), "utf8"), "original");
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});

test("failed controller startup stops only its own launch before removing source", () => {
  const role = source("store-calibration-controller-role.sh");
  const cleanup = role.slice(role.indexOf("stop_failed_controller() {"), role.indexOf("trap teardown EXIT"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "store-start-cleanup-"));
  const script = `set -euo pipefail
owned_name=tt-store-calibration-issuance
manifest=${"a".repeat(64)}
launch=Abcd1234
work=/var/tmp/tt-store-controller.Abcd1234
id=''
armed=0
start_invoked=1
docker() {
  case "$1" in
    ps)
      if [[ "$*" == *"filter name="* ]]; then
        if [[ "$SCENARIO" != uncertain && "$SCENARIO" != renamed && ! -e stopped ]]; then printf '%s\\n' ${"b".repeat(64)}; fi
        if [[ "$SCENARIO" == replacement && -e stopped ]]; then printf '%s\\n' ${"c".repeat(64)}; fi
      elif [[ "$SCENARIO" == renamed || "$SCENARIO" == stop-failed ]]; then
        printf '%s\\n' ${"b".repeat(64)}
      fi
      ;;
    inspect)
      if [[ "$3" == '{{.Name}}' ]]; then printf '/%s\\n' "$owned_name"
      elif [[ "$3" == *store-campaign* ]]; then printf '%s\\n' "$manifest"
      elif [[ "$SCENARIO" == foreign ]]; then printf '%s\\n' Other123
      else printf '%s\\n' "$launch"; fi
      ;;
    stop) if [[ "$SCENARIO" == stop-failed ]]; then return 1; fi; : > stopped ;;
    *) return 2 ;;
  esac
}
sleep() { :; }
rm() { printf '%s\\n' removed; }
${cleanup}
if [[ "$SCENARIO" == renamed ]]; then id=${"b".repeat(64)}; fi
trap teardown EXIT
exit 1
`;
  try {
    for (const scenario of ["owned", "foreign", "uncertain", "renamed", "replacement", "stop-failed"]) {
      const result = spawnSync(platformBash(), ["-s"], { cwd: dir, input: script, encoding: "utf8", timeout: 10000,
        env: { ...process.env, SCENARIO: scenario } });
      assert.equal(result.status, 1, result.stderr);
      assert.equal(result.stdout.includes("removed"), scenario === "owned", scenario);
      assert.equal(result.stderr.includes("CLEANUP_UNVERIFIED"), scenario !== "owned", scenario);
      fs.rmSync(path.join(dir, "stopped"), { force: true });
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});

test("failed ACME controller startup preserves source unless its exact worker stops", () => {
  const role = source("store-calibration-controller-role.sh");
  const stop = role.slice(role.indexOf("  stop_acme_worker() {"), role.indexOf("  if [[ \"$operation\" == acme-retention-stop ]]"));
  const cleanup = role.slice(role.indexOf("  finish_acme_worker() {"), role.indexOf("  trap finish_acme_worker EXIT"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "acme-start-cleanup-"));
  const script = `set -euo pipefail
owned_name=tt-store-calibration-issuance
manifest=${"a".repeat(64)}
nonce=${"d".repeat(64)}
launch=${"e".repeat(32)}
work=/var/tmp/tt-store-acme-retention.Abcd1234
mount=/unused
id=''
armed=0
start_invoked=1
mount_created=1
docker() {
  case "$1" in
    ps)
      if [[ "$*" == *"filter name="* ]]; then
        if [[ "$SCENARIO" != uncertain && "$SCENARIO" != renamed && ! -e stopped ]]; then printf '%s\\n' ${"b".repeat(64)}; fi
        if [[ "$SCENARIO" == replacement && -e stopped ]]; then printf '%s\\n' ${"c".repeat(64)}; fi
      elif [[ "$*" == *"filter label="* ]]; then
        if [[ "$SCENARIO" != uncertain && ! -e stopped ]]; then printf '%s\\n' ${"b".repeat(64)}; fi
      elif [[ "$SCENARIO" == renamed || "$SCENARIO" == stop-failed || ( "$SCENARIO" == normal-stop && ! -e stopped ) ]]; then
        if [[ ! -e stopped ]]; then printf '%s\\n' ${"b".repeat(64)}; fi
      fi
      ;;
    inspect)
      if [[ "$3" == *store-campaign* ]]; then printf '%s\\n' "$manifest"
      elif [[ "$3" == *store-acme-retention* ]]; then printf '%s\\n' "$nonce"
      elif [[ "$SCENARIO" == foreign ]]; then printf '%s\\n' Other123
      else printf '%s\\n' "$launch"; fi
      ;;
    stop) if [[ "$SCENARIO" == stop-failed ]]; then return 1; fi; : > stopped ;;
    *) return 2 ;;
  esac
}
sleep() { :; }
rm() { printf '%s\\n' removed-work; }
rmdir() { printf '%s\\n' removed-mount; }
${stop}
${cleanup}
if [[ "$SCENARIO" == normal-stop ]]; then stop_acme_worker "$launch" ${"b".repeat(64)}; exit 0; fi
if [[ "$SCENARIO" == renamed ]]; then id=${"b".repeat(64)}; fi
trap finish_acme_worker EXIT
exit 1
`;
  try {
    for (const scenario of ["owned", "foreign", "uncertain", "renamed", "replacement", "stop-failed"]) {
      const result = spawnSync(platformBash(), ["-s"], { cwd: dir, input: script, encoding: "utf8", timeout: 10000,
        env: { ...process.env, SCENARIO: scenario } });
      assert.equal(result.status, 1, result.stderr);
      assert.equal(result.stdout.includes("removed-work"), scenario === "owned" || scenario === "renamed", scenario);
      assert.equal(result.stdout.includes("removed-mount"), scenario === "owned" || scenario === "renamed", scenario);
      assert.equal(result.stderr.includes("CLEANUP_UNVERIFIED"), scenario !== "owned" && scenario !== "renamed", scenario);
      fs.rmSync(path.join(dir, "stopped"), { force: true });
    }
    const normal = spawnSync(platformBash(), ["-s"], { cwd: dir, input: script, encoding: "utf8", timeout: 10000,
      env: { ...process.env, SCENARIO: "normal-stop" } });
    assert.equal(normal.status, 0, normal.stderr);
    assert.ok(fs.existsSync(path.join(dir, "stopped")));
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});

test("controller waits only for the exact auto-removed reader and verifies absence", () => {
  const bash = platformBash();
  const role = source("store-calibration-controller-role.sh");
  const stop = role.slice(role.indexOf('if [[ "$operation" == stop ]]'), role.indexOf('[[ "$operation" == start ]]'));
  const script = `set -euo pipefail
operation=stop
owned_name=tt-store-calibration-issuance
manifest=${"a".repeat(64)}
reader=${"b".repeat(64)}
set -- operation=stop identity=fixture manifest="$manifest" id="$reader"
stopping=0
pauses=0
sleep() {
  [[ "$*" == 1 && "$stopping" == 1 ]] || return 2
  pauses=$((pauses + 1))
  printf '%s\\n' wait >&2
}
docker() {
  case "$1" in
    ps)
      if [[ "$*" == "ps --all --quiet --no-trunc --filter name=^/?$owned_name$" ]]; then
        case "$FIXTURE_SCENARIO" in
          same-name-replacement) printf '%s\\n' ${"c".repeat(64)} ;;
          name-readback-failed) return 3 ;;
        esac
        return 0
      fi
      [[ "$*" == "ps --all --quiet --no-trunc --filter id=$reader" ]] || return 2
      if [[ "$stopping" == 0 || "$FIXTURE_SCENARIO" == still-present || "$FIXTURE_SCENARIO" == stop-failed-present ]]; then
        printf '%s\\n' "$reader"
        return 0
      fi
      case "$FIXTURE_SCENARIO" in
        delayed) if [[ "$pauses" -lt 2 ]]; then printf '%s\\n' "$reader"; fi ;;
        substituted-id) printf '%s\\n' ${"c".repeat(64)} ;;
        readback-failed) return 3 ;;
      esac
      ;;
    inspect)
      [[ "$4" == "$reader" ]] || return 2
      if [[ "$3" == '{{.Name}}' ]]; then
        printf '/%s\\n' "$owned_name"
      elif [[ "$FIXTURE_SCENARIO" == wrong-owner ]]; then
        printf '%s\\n' foreign
      else
        printf '%s\\n' "$manifest"
      fi
      ;;
    stop)
      [[ "$*" == "stop --signal SIGUSR2 --time 8 $reader" && "$stopping" == 0 ]] || return 2
      stopping=1
      [[ "$FIXTURE_SCENARIO" != removed && "$FIXTURE_SCENARIO" != stop-failed-present ]]
      ;;
    *) return 2 ;;
  esac
}
${stop}`;
  const run = scenario => spawnSync(bash, ["-s"], {
    input: script, encoding: "utf8", timeout: 10000, env: { ...process.env, FIXTURE_SCENARIO: scenario },
  });
  const gone = run("removed");
  assert.equal(gone.status, 0, gone.stderr);
  assert.equal(gone.stdout.trim(), "CERTOPS_STORE_ISSUANCE_SOURCE_RELEASED");
  assert.equal(gone.stderr, "");
  const delayed = run("delayed");
  assert.equal(delayed.status, 0, delayed.stderr || "the exact reader disappears after two waits");
  assert.equal(delayed.stdout.trim(), "CERTOPS_STORE_ISSUANCE_SOURCE_RELEASED");
  assert.deepEqual(delayed.stderr.trim().split(/\r?\n/), ["wait", "wait"]);
  const stuck = run("still-present");
  assert.equal(stuck.status, 1);
  assert.equal(stuck.stdout, "");
  assert.deepEqual(stuck.stderr.trim().split(/\r?\n/), ["wait", "wait", "wait", "wait"]);
  for (const scenario of ["stop-failed-present", "substituted-id", "same-name-replacement", "wrong-owner"]) {
    const result = run(scenario);
    assert.equal(result.status, 1, scenario);
    assert.equal(result.stdout, "", scenario);
    assert.equal(result.stderr, "", scenario);
  }
  for (const scenario of ["readback-failed", "name-readback-failed"]) {
    const result = run(scenario);
    assert.equal(result.status, 3, scenario);
    assert.equal(result.stdout, "", scenario);
    assert.equal(result.stderr, "", scenario);
  }
});

const controllerFile = path.join(__dirname, "../infra/certops-adcs/run-store-calibration-controller.cjs");

test("Store phase retention keeps its native port for the member lifetime", () => {
  const runtime = source("store-calibration-runtime.cjs");
  assert.match(runtime, /openStoreCutCustodyHttpsClient\(\{ \.\.\.custodyOptions, signal: memberLifetime,/);
  assert.match(runtime, /const namedStorePhaseRetention = Object\.freeze\(\{ native: custody\.native,\s+storeId: role\.custody\.signerSpkiSha256, signal: memberLifetime \}\)/);
  assert.match(runtime, /processTrace: etwActor\.processTrace, retention: custody\.retention, namedStorePhaseRetention,/);
  assert.match(runtime, /assertProgramsHeld, store: namedStorePhaseRetention\.native \}\)/);
  const member = source("run-store-calibration-member.cjs");
  assert.match(member, /return \{\s+\.\.\.runtime, caReader,/);
  assert.match(member, /return \{ evidenceSha256, evidenceReceiptId, nativeReceiptRefs, nativeObservationReadback \}/);
});

function startControllerFixture(queryDatabase, failure) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const custody = generateKeyPairSync("ed25519");
  const spki = key => digest(key.export({ format: "der", type: "spki" }));
  const pem = key => key.export({ format: "pem", type: "pkcs8" });
  const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const workspaceId = "f35820ce-8c18-46c7-bdc7-69e7457a9a15";
  const row = { backend_database: "tokentimer", backend_address: "127.0.0.1", backend_port: 5432, backend_started: "1000000",
    read_only: true, certops_paused: true, no_jobs: true, no_enrollments: true, revision: "1" };
  const roleDir = "/run/store-role";
  const roleBytes = Buffer.from(JSON.stringify({ schema: "certops-adcs-store-native-role-v1", binding,
    custody: { signerSpkiSha256: spki(custody.publicKey) }, readerPublicKeys: {} }));
  const configPath = roleDir + "/controller.json";
  const files = new Map([
    [configPath, Buffer.from(JSON.stringify({ binding, workspaceId, databaseSha256: storeCalibrationDatabaseSha256(row),
      nativeRoleSha256: digest(roleBytes), issuanceSignerSpkiSha256: spki(publicKey) }))],
    [roleDir + "/native-role.json", roleBytes],
    [roleDir + "/issuance-ed25519.pem", pem(privateKey)],
    [roleDir + "/custody-ed25519.pem", pem(custody.privateKey)],
    [roleDir + "/custody-relay-ca.pem", "fixture relay trust"],
    ["/etc/ttqualification/api.key", "fixture TLS key"],
    ["/etc/ttqualification/api.pem", "fixture TLS cert"],
  ]);

  const events = [];
  const diagnostics = [];
  class Pool {
    async query(sql, ids) {
      events.push("sql");
      assert.match(sql, /transaction_read_only/);
      assert.deepEqual(ids, [workspaceId]);
      return queryDatabase(row);
    }
    async end() { events.push("pool closed"); }
  }
  class Server extends EventEmitter {
    listen() {
      events.push("listening");
      queueMicrotask(() => this.emit("listening"));
      setImmediate(() => this.close());
    }
    close() { this.emit("close"); }
    closeAllConnections() {}
  }
  const stubs = {
    "node:fs": { realpathSync: name => name, readFileSync: name => files.get(name),
      lstatSync: name => ({ isFile: () => files.has(name), nlink: 1, size: files.get(name).length, mode: 0o600 }) },
    "node:path": path.posix,
    "node:module": { createRequire: () => name => { assert.equal(name, "pg"); return { Pool }; } },
    "./store-calibration-issuance-https.cjs": { createStoreCalibrationIssuanceHttpsServer: () => new Server() },
    "./store-cut-custody-https.cjs": { createStoreCutCustodyHttpsServer({ diagnostic, retainControllerDiagnostic }) {
      diagnostic.track("write", "a".repeat(64))("durable");
      const server = new Server();
      if (failure === "member-report") server.once("listening", () => {
        void retainControllerDiagnostic("audit-readers", AbortSignal.timeout(1000));
      });
      return { server, close: () => server.close() };
    } },
    "./store-calibration-retained-files.cjs": { openStoreCalibrationRetainedFiles: async () => ({
      cuts: {},
      async retainCngDiagnostic(side, snapshot, signal) {
        signal.throwIfAborted();
        assert.equal(side, "controller");
        diagnostics.push(snapshot);
      },
    }) },
  };
  const load = createRequire(controllerFile);
  const fixtureProcess = Object.assign(new EventEmitter(), {
    platform: "linux", env: { CERTOPS_ADCS_DISPOSABLE_LAB: "1", DB_HOST: "127.0.0.1", DB_PORT: "5432",
      DB_NAME: "tokentimer", DB_USER: "fixture", DB_PASSWORD: "fixture" },
    stderr: { write() { assert.fail("Controller diagnostics must not reach stderr"); } },
    stdout: { write(marker) {
      events.push(marker.trim());
      if (failure === "missing-member-report") fixtureProcess.emit("SIGUSR2");
    } },
  });
  const result = runInNewContext(fs.readFileSync(controllerFile, "utf8") + "\nmain(cli);", {
    require: name => stubs[name] ?? load(name), __dirname: "/app/infra/certops-adcs", module: {},
    cli: [configPath],
    JSON, Buffer, AbortSignal, AbortController, process: fixtureProcess,
  });
  return { events, diagnostics, result };
}

test("controller requires the original pre-install SQL proof before opening ports and declaring readiness", async () => {
  const unavailable = startControllerFixture(() => { throw new Error("fixture database unavailable"); });
  await assert.rejects(unavailable.result, /fixture database unavailable/);
  assert.deepEqual(unavailable.events, ["sql", "pool closed"]);
  assert.equal(unavailable.diagnostics[0].phase, "unavailable");

  const active = startControllerFixture(row => ({ rows: [{ ...row, certops_paused: false }] }));
  await assert.rejects(active.result, /paused, empty workspace/);
  assert.deepEqual(active.events, ["sql", "pool closed"]);

  const ready = startControllerFixture(row => ({ rows: [row] }));
  await ready.result;
  assert.deepEqual(ready.events, ["sql", "listening", "listening", "CERTOPS_STORE_ISSUANCE_SOURCE_READY", "pool closed"]);
  assert.deepEqual(ready.diagnostics, []);
  const diagnostic = startControllerFixture(row => ({ rows: [row] }), "member-report");
  await diagnostic.result;
  assert.deepEqual(diagnostic.events, ready.events);
  assert.equal(diagnostic.diagnostics.length, 1);
  assert.equal(diagnostic.diagnostics[0].side, "controller");
  assert.equal(diagnostic.diagnostics[0].phase, "audit-readers");
  assert.equal(diagnostic.diagnostics[0].events[0].step, "durable");
  const fallback = startControllerFixture(row => ({ rows: [row] }), "missing-member-report");
  await fallback.result;
  assert.deepEqual(fallback.events, ready.events);
  assert.equal(fallback.diagnostics.length, 1);
  assert.equal(fallback.diagnostics[0].phase, "unavailable");
  assert.equal(fallback.diagnostics[0].events[0].step, "durable");
});
