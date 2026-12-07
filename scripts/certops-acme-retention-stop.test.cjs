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

test("ACME stop checks the exact ID when renamed and refuses concurrent replacement", () => {
  const role = read("store-calibration-controller-role.sh");
  const stop = role.slice(role.indexOf("  stop_acme_worker() {"), role.indexOf("  [[ \"$#\" -eq 10 ]]"));
  assert.ok(stop.includes("CERTOPS_ACME_RETENTION_SOURCE_RELEASED"));
  const script = `set -euo pipefail
operation=acme-retention-stop
owned_name=tt-store-calibration-issuance
manifest=${"a".repeat(64)}
nonce=${"d".repeat(64)}
original=${id}
set -- operation=acme-retention-stop identity=fixture manifest="$manifest" nonce="$nonce" id="$original"
if [[ "$SCENARIO" == missing-id ]]; then set -- "\${@:1:4}"; fi
docker() {
  case "$1" in
    ps)
      if [[ "$*" == *"filter name="* ]]; then
        case "$SCENARIO" in
          renamed|renamed-stuck|absent|renamed-foreign) ;;
          replacement-before|replacement-absent) printf '%s\\n' ${replacement} ;;
          replacement-after) if [[ -e stopped ]]; then printf '%s\\n' ${replacement}; else printf '%s\\n' "$original"; fi ;;
          *) if [[ ! -e stopped ]]; then printf '%s\\n' "$original"; fi ;;
        esac
      else
        if [[ "$SCENARIO" == list-failed ]]; then return 1; fi
        if [[ "$SCENARIO" != absent && "$SCENARIO" != replacement-absent && ! -e stopped ]]; then printf '%s\\n' "$original"; fi
      fi ;;
    inspect)
      [[ "$4" == "$original" ]] || return 1
      if [[ "$3" == *store-campaign* ]]; then
        printf '%s\\n' "$manifest"
        if [[ "$SCENARIO" == inspect-failed ]]; then return 1; fi
      elif [[ "$SCENARIO" == renamed-foreign ]]; then printf '%s\\n' ${"e".repeat(64)}
      else printf '%s\\n' "$nonce"; fi ;;
    stop)
      printf '%s\\n' "$4" >> stops
      if [[ "$SCENARIO" == stop-failed || "$SCENARIO" == renamed-stuck ]]; then return 1; fi
      : > stopped ;;
    *) return 2 ;;
  esac
}
sleep() { :; }
${stop}
`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "acme-stop-"));
  try {
    for (const [scenario, succeeds, stopped] of [
      ["normal", true, true], ["renamed", true, true], ["absent", true, false],
      ["renamed-foreign", false, false], ["replacement-before", false, false],
      ["replacement-absent", false, false], ["replacement-after", false, true],
      ["list-failed", false, false], ["inspect-failed", false, false], ["stop-failed", false, true],
      ["renamed-stuck", false, true],
      ["missing-id", false, false],
    ]) {
      const result = spawnSync(bash(), ["-s"], { cwd: dir, input: script, encoding: "utf8", timeout: 10000,
        env: { ...process.env, SCENARIO: scenario } });
      assert.equal(result.status === 0, succeeds, `${scenario}: ${result.stderr}`);
      assert.equal(result.stdout.includes("CERTOPS_ACME_RETENTION_SOURCE_RELEASED"), succeeds, scenario);
      const calls = fs.existsSync(path.join(dir, "stops")) ? fs.readFileSync(path.join(dir, "stops"), "utf8").trim().split("\n") : [];
      assert.deepEqual(calls, stopped ? [id] : [], scenario);
      fs.rmSync(path.join(dir, "stops"), { force: true });
      fs.rmSync(path.join(dir, "stopped"), { force: true });
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 }); }
});

test("caller carries the ready ID and fails closed when the start response is lost", () => {
  const source = read("provision-store-acme-member-runtime.ps1");
  const begin = source.indexOf("    $retentionStartAttempted = $true");
  const end = source.indexOf("\n  }\n  $timeout =", begin);
  const cleanupBegin = source.indexOf("    if ($retentionStartAttempted -and -not $bootstrapCompleted) {");
  const cleanupEnd = source.indexOf("\n  } finally {", cleanupBegin);
  assert.ok(begin >= 0 && end > begin && cleanupBegin >= 0 && cleanupEnd > cleanupBegin);
  const script = `$ErrorActionPreference = 'Stop'
$retentionStop = $null
$retentionStartAttempted = $false
$bootstrapCompleted = $false
$controllerBinding = @('identity=fixture','manifest=fixture','nonce=fixture')
$subscription = 'fixture'
$group = 'fixture'
$controllerScript = 'fixture'
$start = @('operation=acme-retention-start')
$limit = 60
$script:stopCalls = @()
function Refresh-StoreAcmeRuntimeLogin {}
function Invoke-CertOpsVmRunCommand {
  param($SubscriptionId,$ResourceGroup,$Machine,$Script,$Parameters,$TimeoutSeconds,$RefreshAuthentication)
  if ($Parameters[0] -ceq 'operation=acme-retention-start') {
    if ($env:SCENARIO -ceq 'lost') { throw 'Start response unavailable' }
    $message = if ($env:SCENARIO -ceq 'malformed') { 'no ready ID' } else { 'CERTOPS_ACME_RETENTION_SOURCE=${id}' }
    return [pscustomobject]@{value=@([pscustomobject]@{code='ComponentStatus/StdOut/succeeded';message=$message})}
  }
  $script:stopCalls += ,@($Parameters)
  return [pscustomobject]@{value=@([pscustomobject]@{message='CERTOPS_ACME_RETENTION_SOURCE_RELEASED'})}
}
$errorText = ''
try {
${source.slice(begin, end)}
  throw 'Bootstrap failed'
} catch { $errorText = $_.Exception.Message }
try {
${source.slice(cleanupBegin, cleanupEnd)}
} catch { $errorText = $_.Exception.Message }
@{error=$errorText;stopCalls=@($script:stopCalls)} | ConvertTo-Json -Depth 4 -Compress
`;
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  for (const scenario of ["ready", "lost", "malformed"]) {
    const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
      encoding: "utf8", timeout: 15000, env: { ...process.env, SCENARIO: scenario },
    });
    assert.equal(result.status, 0, `${scenario}: ${result.stderr}`);
    const record = JSON.parse(result.stdout.trim());
    if (scenario === "ready") {
      assert.equal(record.error, "Bootstrap failed");
      assert.equal(record.stopCalls.length, 1);
      assert.ok(record.stopCalls[0].includes("id=" + id));
    } else {
      assert.match(record.error, /ID unavailable; cleanup could not be verified/);
      assert.deepEqual(record.stopCalls, []);
    }
  }
});
