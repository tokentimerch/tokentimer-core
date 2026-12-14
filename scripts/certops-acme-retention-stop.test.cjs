"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const infra = path.resolve(__dirname, "../infra/certops-adcs");
const read = name => fs.readFileSync(path.join(infra, name), "utf8");
const id = "b".repeat(64);
const replacement = "c".repeat(64);

function bash() {
  if (process.platform !== "win32") return "/bin/bash";
  const git = spawnSync("git", ["--exec-path"], { encoding: "utf8" });
  assert.equal(git.status, 0);
  return path.resolve(git.stdout.trim(), "../../../bin/bash.exe");
}

const role = read("store-calibration-controller-role.sh");
const mockGuest = `
curl() { printf '%s\\n' "$FIXTURE_IDENTITY"; }
docker() {
  case "$1" in
    ps)
      if [[ -e inspect_removed ]]; then
        printf '%s\\n' "$*" >> post_inspect_reads
        if [[ "$SCENARIO" == inspect-race-list-failure ]]; then return 1; fi
        if [[ "$SCENARIO" == inspect-race-stuck ]]; then printf '%s\\n' ${id}; return; fi
        if [[ "$SCENARIO" == inspect-race-flicker ]]; then
          count="$(wc -l < post_inspect_reads)"
          if ((count > 3)); then printf '%s\\n' ${id}; fi
          return
        fi
        if [[ "$SCENARIO" == inspect-race-replacement && "$*" == *"filter name="* ]]; then printf '%s\\n' ${replacement}; fi
        if [[ "$SCENARIO" == inspect-race-label-replacement && "$*" == *"filter label="* ]]; then printf '%s\\n' ${replacement}; fi
        return
      fi
      if [[ "$*" == *"filter name="* ]]; then
        case "$SCENARIO" in
          renamed|unknown-renamed|unknown-absent|renamed-stuck|absent|renamed-foreign|launch-foreign|collision|collision-after) ;;
          replacement-before|replacement-absent) printf '%s\\n' ${replacement} ;;
          replacement-after) if [[ -e stopped ]]; then printf '%s\\n' ${replacement}; else printf '%s\\n' ${id}; fi ;;
          race-removal) if [[ ! -e pending ]]; then printf '%s\\n' ${id}; fi ;;
          race-reverse) if [[ ! -e pending ]]; then printf '%s\\n' ${id}; fi ;;
          race-before) if [[ ! -e removed ]]; then printf '%s\\n' ${id}; fi ;;
          *) if [[ ! -e stopped ]]; then printf '%s\\n' ${id}; fi ;;
        esac
      elif [[ "$*" == *"filter label="* ]]; then
        if [[ "$SCENARIO" == list-failed ]]; then return 1; fi
        case "$SCENARIO" in
          absent|unknown-absent|replacement-absent) ;;
          collision) printf '%s\\n%s\\n' ${id} ${replacement} ;;
          collision-after) if [[ -e stopped ]]; then printf '%s\\n' ${replacement}; else printf '%s\\n' ${id}; fi ;;
          race-removal) if [[ ! -e removed ]]; then printf '%s\\n' ${id}; fi ;;
          race-before) ;;
          race-reverse)
            if [[ ! -e removed ]]; then
              printf '%s\\n' ${id}
              if [[ -e pending ]]; then : > removed; fi
            fi ;;
          *) if [[ ! -e stopped ]]; then printf '%s\\n' ${id}; fi ;;
        esac
      else
        if [[ "$SCENARIO" == race-before && ! -e removed ]]; then
          printf '%s\\n' ${id}
          : > removed
        elif [[ "$SCENARIO" == race-removal && -e pending && ! -e removed ]]; then
          printf '%s\\n' ${id}
          : > removed
        elif [[ "$SCENARIO" != absent && "$SCENARIO" != replacement-absent && "$SCENARIO" != race-removal && "$SCENARIO" != race-before && "$SCENARIO" != race-reverse && ! -e stopped ]]; then printf '%s\\n' ${id}; fi
      fi ;;
    inspect)
      [[ "$4" == ${id} ]] || return 1
      if [[ "$SCENARIO" == *inspect-race* ]]; then
        if [[ "$SCENARIO" == *retention && "$3" == *store-acme-retention* ||
              "$SCENARIO" == *launch && "$3" == *store-launch* ||
              "$SCENARIO" != *retention && "$SCENARIO" != *launch && "$3" == *store-campaign* ]]; then
          : > inspect_removed
          return 1
        fi
      fi
      if [[ "$3" == *store-campaign* ]]; then
        printf '%s\\n' "$manifest"
        if [[ "$SCENARIO" == inspect-failed ]]; then return 1; fi
      elif [[ "$SCENARIO" == renamed-foreign ]]; then printf '%s\\n' ${"e".repeat(64)}
      elif [[ "$3" == *store-launch* ]]; then
        if [[ "$SCENARIO" == launch-foreign ]]; then printf '%s\\n' ${"f".repeat(32)}; else printf '%s\\n' "$FIXTURE_LAUNCH"; fi
      else printf '%s\\n' "$nonce"; fi ;;
    stop)
      printf '%s\\n' "$4" >> stops
      if [[ "$SCENARIO" == stop-failed || "$SCENARIO" == renamed-stuck ]]; then return 1; fi
      if [[ "$SCENARIO" == race-removal || "$SCENARIO" == race-reverse ]]; then : > pending; return; fi
      : > stopped ;;
    *) return 2 ;;
  esac
}
sleep() { :; }
`;

function runCaller(scenario) {
  const source = read("provision-store-acme-member-runtime.ps1");
  const begin = source.indexOf("    $retentionLaunch = [Guid]::NewGuid()");
  const end = source.indexOf("\n  }\n  $timeout =", begin);
  const cleanupBegin = source.indexOf("    if ($retentionStartAttempted -and -not $bootstrapCompleted) {");
  const cleanupEnd = source.indexOf("\n  } finally {", cleanupBegin);
  assert.ok(begin >= 0 && end > begin && cleanupBegin >= 0 && cleanupEnd > cleanupBegin);
  const script = `$ErrorActionPreference = 'Stop'
$retentionStop = $null
$retentionStartAttempted = $false
$controllerStartMayBeRunning = $false
$memberMayBeRunning = $false
$bootstrapCompleted = $false
$subscription = '11111111-1111-4111-8111-111111111111'
$group = 'tt-certops-123-1'
$controllerBinding = @("identity=/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/control-plane",'manifest=${"a".repeat(64)}','nonce=${"d".repeat(64)}')
$binding = @{workflowCommit='${"a".repeat(40)}'}
$prepared = @{controller=@{apiContainerId='${id}';apiImageId='sha256:${"f".repeat(64)}'};mediaSource='${"a".repeat(40)}'}
$sourceHash = '${"c".repeat(64)}'
$command = @{RetentionAdmissionBase64='YQ=='}
$expiry = if ($env:SCENARIO -ceq 'short-lease') { [DateTimeOffset]::UtcNow.AddMinutes(6) } else { [DateTimeOffset]::UtcNow.AddMinutes(10) }
$controllerScript = 'fixture'
$script:calls = @()
. '${path.join(infra, "arm-operation.ps1").replace(/'/g, "''")}'
. '${path.join(infra, "store-acme-retention-arm-readback.ps1").replace(/'/g, "''")}'
function Refresh-StoreAcmeRuntimeLogin {}
function Invoke-CertOpsArmOperation {
  param($Uri,$SubscriptionId,$Body,$RefreshAuthentication,$TimeoutSeconds,$PollSeconds,$SubmissionDeadline,$ObservationDeadline,$MaxSubmissionAttempts)
  $request = $Body | ConvertFrom-Json
  $script:calls += ,$request
  if ($request.parameters[0].value -ceq 'acme-retention-start') {
    if ($SubmissionDeadline -ne $expiry.AddSeconds(-360) -or $ObservationDeadline -ne $SubmissionDeadline) {
      throw 'Start deadline not forwarded'
    }
    if ($env:SCENARIO -ceq 'start-rejected') {
      $failure = [InvalidOperationException]::new('Start rejected')
      $failure.Data['CertOpsArmNotSubmitted'] = $true
      throw $failure
    }
    if ($env:SCENARIO -ceq 'lost') { throw 'Start response unavailable' }
    $message = if ($env:SCENARIO -ceq 'malformed') { 'no ready ID' } else { 'CERTOPS_ACME_RETENTION_SOURCE=${id}' }
    if ($env:SCENARIO -ceq 'linux') {
      return [pscustomobject]@{value=@([pscustomobject]@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`n$message\`n[stderr]\`n"})}
    }
    return [pscustomobject]@{value=@([pscustomobject]@{code='ComponentStatus/StdOut/succeeded';message=$message})}
  }
  if ($SubmissionDeadline -le [DateTimeOffset]::UtcNow -or $SubmissionDeadline -gt $expiry.AddSeconds(-60) -or
      ($MaxSubmissionAttempts -eq 13 -and $SubmissionDeadline -gt [DateTimeOffset]::UtcNow.AddSeconds($TimeoutSeconds - 90)) -or
      ($env:SCENARIO -in 'cleanup-near-90','cleanup-near-60' -and $MaxSubmissionAttempts -ne 1) -or
      ($env:SCENARIO -notin 'cleanup-near-90','cleanup-near-60' -and $MaxSubmissionAttempts -ne 13) -or
      $ObservationDeadline -ne $expiry.AddSeconds(-1) -or
      $TimeoutSeconds -gt [Math]::Ceiling(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds) -or
      $TimeoutSeconds -lt 60 -or $TimeoutSeconds -gt 360) {
    throw 'Cleanup deadline or timeout not forwarded'
  }
  if ($env:SCENARIO -ceq 'stop-error') { throw 'Cleanup response unavailable' }
  if ($env:SCENARIO -ceq 'bad-stop') {
    return [pscustomobject]@{value=@([pscustomobject]@{code='ComponentStatus/StdErr/failed';message='CERTOPS_ACME_RETENTION_SOURCE_RELEASED'})}
  }
  if ($env:SCENARIO -ceq 'linux') {
    return [pscustomobject]@{value=@([pscustomobject]@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`nCERTOPS_ACME_RETENTION_SOURCE_RELEASED\`n[stderr]\`n"})}
  }
  return [pscustomobject]@{value=@([pscustomobject]@{code='ComponentStatus/StdOut/succeeded';message='CERTOPS_ACME_RETENTION_SOURCE_RELEASED'})}
}
$errorText = ''
try {
${source.slice(begin, end)}
  throw 'Bootstrap failed'
} catch { $errorText = $_.Exception.Message }
if ($env:SCENARIO -ceq 'cleanup-expired') { $expiry = [DateTimeOffset]::UtcNow.AddSeconds(45) }
if ($env:SCENARIO -ceq 'cleanup-near-90') { $expiry = [DateTimeOffset]::UtcNow.AddSeconds(89) }
if ($env:SCENARIO -ceq 'cleanup-near-60') { $expiry = [DateTimeOffset]::UtcNow.AddSeconds(65) }
try {
${source.slice(cleanupBegin, cleanupEnd)}
} catch { $errorText = $_.Exception.Message }
@{error=$errorText;calls=@($script:calls)} | ConvertTo-Json -Depth 12 -Compress
`;
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
    encoding: "utf8", timeout: 15000, env: { ...process.env, SCENARIO: scenario },
  });
  assert.equal(result.status, 0, `${scenario}: ${result.stderr}`);
  return JSON.parse(result.stdout.trim());
}

test("caller preserves launch identity and avoids stopping an uncertain controller start", () => {
  const launches = new Set();
  for (const scenario of ["ready", "lost", "malformed"]) {
    const record = runCaller(scenario);
    assert.equal(record.calls.length, scenario === "lost" ? 1 : 2, scenario);
    const [start, stop] = record.calls;
    assert.equal(start.commandId, "RunShellScript");
    assert.deepEqual(start.parameters.map(p => p.name), ["operation", "identity", "manifest", "nonce", "launch", "source", "archive", "api", "image", "media", "admission"]);
    assert.match(start.parameters[4].value, /^[a-f0-9]{32}$/);
    if (stop) {
      assert.equal(stop.commandId, "RunShellScript");
      assert.deepEqual(stop.parameters.map(p => p.name), ["operation", "identity", "manifest", "nonce", "launch", "id"]);
      assert.equal(stop.parameters[4].value, start.parameters[4].value);
      assert.equal(stop.parameters[5].value, scenario === "ready" ? id : "unknown");
    }
    assert.match(record.error, scenario === "ready" ? /Bootstrap failed/ : scenario === "lost" ? /start may still be running/ : /did not report a ready listener/);
    launches.add(start.parameters[4].value);
  }
  assert.equal(launches.size, 3);
});

test("caller reports cleanup failures and rejects a release marker in failed output", () => {
  assert.match(runCaller("stop-error").error, /cleanup could not be verified/);
  assert.match(runCaller("bad-stop").error, /cleanup could not be verified/);
  assert.equal(runCaller("linux").error, "Bootstrap failed");
});

test("caller reserves cleanup time and reports an expired cleanup as unverified", () => {
  const short = runCaller("short-lease");
  assert.match(short.error, /lacks the controller cleanup reserve/);
  assert.equal(short.calls.length, 0);
  const rejected = runCaller("start-rejected");
  assert.match(rejected.error, /Start rejected/);
  assert.equal(rejected.calls.length, 1);
  const expired = runCaller("cleanup-expired");
  assert.match(expired.error, /cleanup could not be verified before lease expiry/);
  assert.equal(expired.calls.length, 1);
  for (const scenario of ["cleanup-near-90", "cleanup-near-60"]) {
    const result = runCaller(scenario);
    assert.equal(result.error, "Bootstrap failed", scenario);
    assert.equal(result.calls.length, 2, scenario);
  }
});

test("member dispatch deadlines preserve cleanup and uncertain dispatches do not stop the worker", () => {
  const source = read("provision-store-acme-member-runtime.ps1");
  const begin = source.indexOf("  $timeout = [int][Math]::Min(900");
  const end = source.indexOf("\n  $evidence =", begin);
  const cleanupBegin = source.indexOf("    if ($retentionStartAttempted -and -not $bootstrapCompleted) {");
  const cleanupEnd = source.indexOf("\n  } finally {", cleanupBegin);
  assert.ok(begin >= 0 && end > begin && cleanupBegin >= 0 && cleanupEnd > cleanupBegin);
  const script = `$ErrorActionPreference = 'Stop'
$expiry = [DateTimeOffset]::UtcNow.AddMinutes(10)
$subscription = '11111111-1111-4111-8111-111111111111'
$group = 'tt-certops-123-1'
$command = @{fixture='value'}
$binding = @{request=@{runtime=@{}}}
$registration = @{}
$observed = 'vm'
$guest = 'fixture'
$controllerScript = 'fixture'
$retentionStop = @('operation=acme-retention-stop')
$retentionStartAttempted = $true
$controllerStartMayBeRunning = $false
$memberMayBeRunning = $false
$bootstrapCompleted = $false
$script:stops = 0
function Refresh-StoreAcmeRuntimeLogin {}
function Read-AcmeRetentionCommandStdout { return 'CERTOPS_ACME_RETENTION_SOURCE_RELEASED' }
function Read-CertOpsStoreMemberVmId { param($Registration) return 'vm' }
function Read-StoreAcmeRuntimeReadback {
  if ($env:SCENARIO -ceq 'bad-receipt') { throw 'Unverified member receipt' }
  return @{recipient=@{}}
}
function Invoke-CertOpsVmRunCommand {
  param($SubscriptionId,$ResourceGroup,$Machine,$Script,$Parameters,$TimeoutSeconds,$SubmissionDeadline,$ObservationDeadline,$MaxSubmissionAttempts,$RefreshAuthentication)
  if ($Machine -ceq 'windows-agent') {
    if ($SubmissionDeadline -ne $expiry.AddSeconds(-360) -or $ObservationDeadline -ne $SubmissionDeadline) { throw 'Member deadline not forwarded' }
    if ($env:SCENARIO -ceq 'uncertain') { throw 'Accepted operation may be running' }
    if ($env:SCENARIO -ceq 'rejected') {
      $failure = [InvalidOperationException]::new('Explicitly rejected')
      $failure.Data['CertOpsArmNotSubmitted'] = $true
      throw $failure
    }
    return @{value='completed'}
  }
  $script:stops++
  return @{value='stopped'}
}
$errorText = ''
try {
${source.slice(begin, end)}
  throw 'Subsequent verification failed'
} catch { $errorText = $_.Exception.Message }
try {
${source.slice(cleanupBegin, cleanupEnd)}
} catch { $errorText = $_.Exception.Message }
@{error=$errorText;stops=$script:stops} | ConvertTo-Json -Compress
`;
  for (const [scenario, stops, error] of [
    ["uncertain", 0, /may still be running/],
    ["bad-receipt", 0, /may still be running/],
    ["rejected", 1, /Explicitly rejected/],
    ["completed", 1, /Subsequent verification failed/],
  ]) {
    const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], {
      encoding: "utf8", timeout: 15000, env: { ...process.env, SCENARIO: scenario },
    });
    assert.equal(result.status, 0, result.stderr);
    const record = JSON.parse(result.stdout.trim());
    assert.equal(record.stops, stops, scenario);
    assert.match(record.error, error, scenario);
  }
});

test("RunShellScript receives positional values and stops only the exact launch, including renamed workers", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "acme-stop-"));
  try {
    const ready = runCaller("ready").calls[1].parameters.map(p => p.value);
    const unknown = runCaller("malformed").calls[1].parameters.map(p => p.value);
    for (const [scenario, succeeds, stopped] of [
      ["normal", true, true], ["renamed", true, true], ["absent", true, false],
      ["race-removal", true, true], ["race-reverse", true, true], ["race-before", true, false],
      ["unknown-renamed", true, true], ["unknown-absent", false, false],
      ["renamed-foreign", false, false], ["launch-foreign", false, false],
      ["collision", false, false], ["collision-after", false, true],
      ["replacement-before", false, false], ["replacement-absent", false, false],
      ["replacement-after", false, true], ["list-failed", false, false],
      ["inspect-failed", false, false], ["stop-failed", false, true], ["renamed-stuck", false, true],
      ["missing-id", false, false], ["invalid-id", false, false], ["wrong-id", false, false],
    ]) {
      let args = (scenario.startsWith("unknown") ? unknown : ready).slice();
      if (scenario === "missing-id") args.pop();
      if (scenario === "invalid-id") args[5] = "id=" + id;
      if (scenario === "wrong-id") args[5] = replacement;
      const result = spawnSync(bash(), ["-s", "--", ...args], { cwd: dir, input: mockGuest + role, encoding: "utf8", timeout: 10000,
        env: { ...process.env, SCENARIO: scenario, FIXTURE_IDENTITY: args[1], FIXTURE_LAUNCH: args[4] } });
      assert.equal(result.status === 0, succeeds, `${scenario}: ${result.stderr}`);
      assert.equal(result.stdout.includes("CERTOPS_ACME_RETENTION_SOURCE_RELEASED"), succeeds, scenario);
      const calls = fs.existsSync(path.join(dir, "stops")) ? fs.readFileSync(path.join(dir, "stops"), "utf8").trim().split("\n") : [];
      assert.deepEqual(calls, stopped ? [id] : [], scenario);
      fs.rmSync(path.join(dir, "stops"), { force: true });
      fs.rmSync(path.join(dir, "stopped"), { force: true });
      fs.rmSync(path.join(dir, "pending"), { force: true });
      fs.rmSync(path.join(dir, "removed"), { force: true });
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});

test("inspection races require repeated absence of the discovered ID, name and launch", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "acme-inspect-race-"));
  try {
    const known = runCaller("ready").calls[1].parameters.map(p => p.value);
    const unknown = runCaller("malformed").calls[1].parameters.map(p => p.value);
    for (const [scenario, succeeds] of [
      ["inspect-race-campaign", true], ["inspect-race-retention", true], ["inspect-race-launch", true],
      ["unknown-inspect-race-campaign", true], ["inspect-race-stuck", false],
      ["inspect-race-flicker", false],
      ["inspect-race-replacement", false], ["inspect-race-label-replacement", false],
      ["inspect-race-list-failure", false],
    ]) {
      const args = scenario.startsWith("unknown") ? unknown : known;
      const result = spawnSync(bash(), ["-s", "--", ...args], { cwd: dir, input: mockGuest + role, encoding: "utf8", timeout: 10000,
        env: { ...process.env, SCENARIO: scenario, FIXTURE_IDENTITY: args[1], FIXTURE_LAUNCH: args[4] } });
      assert.equal(result.status === 0, succeeds, `${scenario}: ${result.stderr}`);
      assert.equal(result.stdout.includes("CERTOPS_ACME_RETENTION_SOURCE_RELEASED"), succeeds, scenario);
      assert.equal(fs.existsSync(path.join(dir, "stops")), false, scenario);
      const reads = fs.readFileSync(path.join(dir, "post_inspect_reads"), "utf8").trim().split("\n");
      if (succeeds) {
        assert.equal(reads.length, 6, scenario);
        for (const filter of ["filter id=", "filter name=", "filter label="]) {
          assert.equal(reads.filter(line => line.includes(filter)).length, 2, scenario);
        }
      }
      fs.rmSync(path.join(dir, "inspect_removed"), { force: true });
      fs.rmSync(path.join(dir, "post_inspect_reads"), { force: true });
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});

test("start accepts ARM positional values including padded admission and rejects launch collisions", () => {
  const args = runCaller("ready").calls[0].parameters.map(p => p.value);
  assert.equal(args[10], "YQ==");
  const mock = `
curl() { printf '%s\\n' "$FIXTURE_IDENTITY"; }
docker() {
  case "$1" in
    ps)
      if [[ "$*" == *"filter label="* && "$SCENARIO" == collision ]]; then printf '%s\\n' ${replacement}; fi ;;
    inspect) printf '%s\\n' reached-inspect >&2; return 1 ;;
    *) return 2 ;;
  esac
}
git() { printf '%s\\n' ${"a".repeat(40)}; }
`;
  for (const scenario of ["valid", "collision"]) {
    const result = spawnSync(bash(), ["-s", "--", ...args], { input: mock + role, encoding: "utf8", timeout: 10000,
      env: { ...process.env, SCENARIO: scenario, FIXTURE_IDENTITY: args[1] } });
    assert.notEqual(result.status, 0, scenario);
    assert.equal(result.stderr.includes("reached-inspect"), scenario === "valid", scenario);
  }
});

test("controller readback shell forwards ARM values without stripping base64 padding", () => {
  const binding = Buffer.from('{"a":1}').toString("base64");
  const nonce = "d".repeat(64);
  const mock = `
python3() {
  [[ "$1" == - && "$2" == "$BINDING" && "$3" == "$NONCE" ]] || return 19
  printf '%s\\n' 'FORWARDED'
}
`;
  const script = mock + read("read-store-acme-retention-controller.sh");
  for (const [args, expected] of [
    [[binding, nonce], true], [["binding=" + binding, nonce], false],
    [[binding], false], [[binding, nonce, "extra"], false],
  ]) {
    const result = spawnSync(bash(), ["-s", "--", ...args], { input: script, encoding: "utf8", timeout: 10000,
      env: { ...process.env, BINDING: binding, NONCE: nonce } });
    assert.equal(result.status === 0, expected, result.stderr);
    assert.equal(result.stdout.includes("FORWARDED"), expected);
  }
});

test("Linux success envelopes require unambiguous stdout and empty stderr", () => {
  const script = `
. '${path.join(infra, "store-acme-retention-arm-readback.ps1").replace(/'/g, "''")}'
$records = @(
  @{ok=$true; linux=$true; values=@(@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`nmarker\`n[stderr]\`n"})}
  @{ok=$true; linux=$true; values=@(@{code='ComponentStatus/StdOut/succeeded';message="marker\`n"},@{code='ComponentStatus/StdErr/succeeded';message=''})}
  @{ok=$false; linux=$false; values=@(@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`nmarker\`n[stderr]\`n"})}
  @{ok=$false; linux=$true; values=@(@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`n\`n[stderr]\`nmarker"})}
  @{ok=$false; linux=$true; values=@(@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`nmarker\`n"})}
  @{ok=$false; linux=$true; values=@(@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`nmarker\`n[stderr]\`n[stderr]\`n"})}
  @{ok=$false; linux=$true; values=@(@{code='ProvisioningState/failed';message="Enable succeeded: \`n[stdout]\`nmarker\`n[stderr]\`n"})}
  @{ok=$false; linux=$true; values=@(@{code='ComponentStatus/StdOut/succeeded';message='marker'},@{code='ComponentStatus/StdErr/succeeded';message='error'})}
  @{ok=$false; linux=$true; values=@(@{code='ComponentStatus/StdOut/succeeded';message='marker'},@{code='ComponentStatus/StdOut/succeeded';message='marker'})}
  @{ok=$false; linux=$true; values=@(@{code='ProvisioningState/succeeded';message="Enable succeeded: \`n[stdout]\`nmarker\`n[stderr]\`n"},@{code='ComponentStatus/StdOut/failed';message=''})}
)
foreach ($record in $records) {
  $accepted = $false
  try { $out = Read-AcmeRetentionCommandStdout ([pscustomobject]@{value=$record.values}) $record.linux; $accepted = $out.Trim() -ceq 'marker' } catch {}
  if ($accepted -ne $record.ok) { throw ("Unexpected Run Command envelope acceptance: " + ($record | ConvertTo-Json -Depth 4 -Compress)) }
}
`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "acme-output-"));
  try {
    const file = path.join(dir, "probe.ps1");
    fs.writeFileSync(file, script);
    const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", file], { encoding: "utf8", timeout: 15000 });
    assert.equal(result.status, 0, result.stdout + result.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});
