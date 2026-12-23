"use strict";
// Pure contract controls only: no Win32 process or service operations execute.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const helper = require("../tests/e2e/helpers/certops-windows-owned-process");
const identity = {
  pid: 123,
  parentPid: 122,
  createdAt: "2026-10-14T10:00:00.1234567Z",
  executable: "C:\\fixture\\node.exe",
  commandSha256: "a".repeat(64),
};
function proof() {
  return {
    scope: "exact-owned-native-process-handle-termination",
    rootPid: 123,
    rootNativeCreatedTicks: "134000000000000000",
    capturedProcessCount: 2,
    atomicTreeContainmentQualified: false,
    ...Object.fromEntries(helper.FLAGS.map((key) => [key, true])),
  };
}
test("exact original identity and finite native termination proof are required", () => {
  assert.equal(helper.validateIdentity(identity), true);
  assert.equal(helper.verifyProof(proof(), identity), true);
  for (const key of [
    "pid",
    "parentPid",
    "createdAt",
    "executable",
    "commandSha256",
  ]) {
    const changed = {
      ...identity,
      [key]:
        key === "pid" || key === "parentPid"
          ? 999
          : key === "createdAt"
            ? "2026-10-14T10:00:00.1234568Z"
            : key === "executable"
              ? "C:\\foreign\\node.exe"
              : "b".repeat(64),
    };
    assert.throws(() => helper.sameIdentity(changed, identity));
  }
  for (const key of helper.FLAGS) {
    assert.throws(() =>
      helper.verifyProof({ ...proof(), [key]: false }, identity),
    );
    const missing = proof();
    delete missing[key];
    assert.throws(() => helper.verifyProof(missing, identity));
  }
  assert.throws(() =>
    helper.verifyProof(
      { ...proof(), atomicTreeContainmentQualified: true },
      identity,
    ),
  );
  assert.throws(() =>
    helper.verifyProof({ ...proof(), rootPid: 999 }, identity),
  );
  assert.throws(() =>
    helper.terminateOwnedProcessTree({
      identity,
      run: () => assert.fail("No unowned process invocation"),
    }),
  );
});
test("native driver retains handles in one invocation and refuses ambiguous ancestry", () => {
  const source = fs.readFileSync(
    require.resolve("../tests/e2e/helpers/certops-windows-owned-process.ps1"),
    "utf8",
  );
  assert.match(source, /Immediate-parent ancestry creation mismatch/);
  assert.match(source, /CreatedMicroseconds/);
  assert.match(source, /ReadAllBytes/);
  assert.match(source, /ComputeHash\(\$bytes\)/);
  assert.match(source, /UTF8.GetString\(\$bytes\)/);
  assert.doesNotMatch(source, /taskkill|Stop-Process/);
  assert.match(source, /TerminateProcess\(handle,238\)/);
  assert.match(source, /rootNativeCreatedTicks=/);
});

test("only the original handle can confirm an exit during the final lookup", () => {
  const source = fs.readFileSync(
    require.resolve("../tests/e2e/helpers/certops-windows-owned-process.ps1"),
    "utf8",
  );
  const lookup = source.match(/^function Get-LiveProcessIdentity\(\$entry\)\{[\s\S]*?^\}/m);
  assert.ok(lookup);
  assert.equal(source.match(/\$fresh=Get-LiveProcessIdentity \$entry/g)?.length, 2);
  assert.match(lookup[0], /\.Exited\)[\s\S]*Get-CimInstance[\s\S]*\.Exited\)[\s\S]*Identity \$row/);
  if (process.platform !== "win32") return;
  // Exercise the real guard with a simulated CIM response. No OS process is targeted.
  const script = `
    $ErrorActionPreference='Stop'
    ${lookup[0]}
    function Identity($row){
      if(!$row -or !$row.CommandLine){throw 'incomplete'}
      return $row
    }
    function Get-CimInstance($class,$Filter){
      $script:calls++
      $entry.handle.Exited=$script:exits
      return $script:row
    }
    foreach($exits in $false,$true){
      foreach($row in $null,@{},@{CommandLine='live'}){
        $entry=@{handle=@{Exited=$false};identity=@{pid=123}}
        $calls=0
        try{
          $result=Get-LiveProcessIdentity $entry
          if($exits){if($null -ne $result){throw 'used stale row'}}
          elseif(!$row.CommandLine -or $result.CommandLine -ne 'live'){throw 'accepted missing identity'}
        }catch{
          if($exits -or $row.CommandLine -or $_.Exception.Message -ne 'incomplete'){throw}
        }
        if($calls -ne 1){throw 'expected exactly one lookup'}
      }
    }
    $entry.handle.Exited=$true
    $calls=0
    if($null -ne (Get-LiveProcessIdentity $entry) -or $calls){throw 'looked up an exited handle'}
  `;
  require("node:child_process").execFileSync("powershell.exe", [
    "-NoProfile", "-NonInteractive", "-Command", script,
  ]);
});

test("a process tree that changes during the capture is captured again before any termination", () => {
  const source = fs.readFileSync(
    require.resolve("../tests/e2e/helpers/certops-windows-owned-process.ps1"),
    "utf8",
  );
  const capture = source.match(/^ \$capture=[\s\S]*?(?=^ # Root first prevents)/m)?.[0];
  const close = source.match(/^function Close-RetainedHandles[^\n]+/m)?.[0];
  const image = source.match(/^function Test-RetainedImage\([^\n]+[\s\S]*?^\}/m)?.[0];
  const live = source.match(/^function Get-LiveProcessIdentity\(\$entry\)\{[\s\S]*?^\}/m)?.[0];
  assert.ok(capture && close && image && live);
  assert.doesNotMatch(capture, /Terminate/);
  if (process.platform !== "win32") return;
  // Simulated processes and handles. No OS process is opened or stopped.
  const script = String.raw`
    $ErrorActionPreference='Stop'
    Add-Type -TypeDefinition 'using System; public sealed class RetainedFixtureProcess : IDisposable { public static int Open; public RetainedFixtureProcess(uint pid){Open++;} public string Image {get{return "C:\\agent.exe";}} public string Sid {get{return "S-1-5-18";}} public bool Exited {get{return false;}} public string CreatedTicks {get{return "1";}} public string CreatedMicroseconds {get{return "2026-01-01T00:00:00.000000Z";}} public void Dispose(){Open--;} }'
    ${close}
    ${image}
    ${live}
    function Identity($row){return @{pid=$row.ProcessId;parentPid=$row.ParentProcessId;executable='C:\agent.exe'}}
    function Same($a,$b){return $a.pid -eq $b.pid -and $a.parentPid -eq $b.parentPid}
    function Row($id,$parent){return [pscustomobject]@{ProcessId=$id;ParentProcessId=$parent;CreationDate=[datetime]::new(2026,1,1,0,0,0,[DateTimeKind]::Utc)}}
    function Get-CimInstance($class,$Filter){return ($agent,$old,$new|Where-Object {$Filter -eq "ProcessId=$($_.ProcessId)"})}
    function Start-Sleep([int]$Milliseconds){$script:waits++}
    function Inventory(){$script:reads++;return $views[[Math]::Min($script:reads,$views.Count)-1]}
    function Capture($views){
      $script:reads=0;$script:waits=0;$handles=@()
      ${capture}
      return @{pids=@($handles|ForEach-Object {$_.identity.pid});waits=$script:waits}
    }
    $agent=Row 10 1;$old=Row 11 10;$new=Row 12 10
    $root=Identity $agent
    # One command ends and another one starts between the two inventories.
    $result=Capture @(,@($agent,$old);,@($agent,$new);,@($agent,$new);,@($agent,$new))
    if(($result.pids -join ',') -cne '10,12' -or $result.waits -ne 1){throw "unexpected capture $($result.pids -join ',') after $($result.waits) retries"}
    if([RetainedFixtureProcess]::Open -ne 2){throw 'a refused capture kept its handles'}
    # An unchanged tree needs one capture.
    $result=Capture @(,@($agent,$old);,@($agent,$old))
    if(($result.pids -join ',') -cne '10,11' -or $result.waits -ne 0){throw 'unchanged tree captured again'}
    # Another process under the same ID never replaces the original one.
    [RetainedFixtureProcess]::Open=0
    $agent=Row 10 2
    function Start-Sleep([int]$Milliseconds){throw 'original root is gone'}
    try{$null=Capture @(,@($agent,$old));throw 'replaced root accepted'}catch{if($_.Exception.Message -cne 'original root is gone'){throw}}
    if([RetainedFixtureProcess]::Open -ne 0){throw 'a refused root kept a handle'}
    # A caught refusal must not become the exit code.
    exit 0
  `;
  require("node:child_process").execFileSync("powershell.exe", [
    "-NoProfile", "-NonInteractive", "-Command", script,
  ]);
});

test("retained images only accept the same absolute path after folding dot segments", () => {
  const source = fs.readFileSync(
    require.resolve("../tests/e2e/helpers/certops-windows-owned-process.ps1"),
    "utf8",
  );
  const check = source.match(/^function Test-RetainedImage\([^\n]+[\s\S]*?^\}/m);
  assert.ok(check);
  assert.match(source, /Test-RetainedImage \$entry\.nativeImage \$identity\.executable/);
  assert.match(source, /\.Terminate\(\$entry\.createdTicks,\$entry\.nativeImage\)/);
  assert.match(source, /\$a\.executable -ieq \$b\.executable/);
  if (process.platform !== "win32") return;
  const script = String.raw`
    $ErrorActionPreference='Stop'
    ${check[0]}
    $native='C:\Program Files\Git\usr\bin\bash.exe'
    foreach($image in @($native,'c:\Program Files\Git\bin\..\usr\bin\bash.exe','C:\Program Files\Git\.\usr\bin\bash.exe')){
      if(!(Test-RetainedImage $native $image)){throw 'same image rejected'}
    }
    foreach($image in @(
      'C:\Program Files\Git\bin\..\usr\bin\other.exe',
      'D:\Program Files\Git\bin\..\usr\bin\bash.exe',
      'C:\..\Program Files\Git\usr\bin\bash.exe',
      'C:Program Files\Git\.\usr\bin\bash.exe',
      '\\server\share\..\usr\bin\bash.exe',
      'C:\Program Files\Git\.\usr\bin\bash.exe:stream',
      'C:\Program Files\Git\bad.\..\usr\bin\bash.exe',
      'C:\Program Files\Git\..\Git\usr\bin\bash.exe.',
      'C:\Program Files\Git\usr\bin\\.\bash.exe'
    )){
      if(Test-RetainedImage $native $image){throw 'different or ambiguous image accepted'}
    }
  `;
  require("node:child_process").execFileSync("powershell.exe", [
    "-NoProfile", "-NonInteractive", "-Command", script,
  ]);
});

test("failed identity capture remains sticky even if its guard disappears", () => {
  const os = require("node:os"),
    path = require("node:path");
  const root = fs.mkdtempSync(
    path.join(os.tmpdir(), "certops-owned-process-contract-"),
  );
  try {
    assert.throws(() =>
      helper.captureProcessIdentity({
        expectedIdentity: identity,
        powershell: () => JSON.stringify({ ...identity, parentPid: 999 }),
        workDir: root,
        commandRoots: [path.join(root, "exact-agent.js")],
      }),
    );
    fs.unlinkSync(path.join(root, helper.guardName));
    assert.throws(
      () => helper.assertCleanupSafe(root),
      /ownership remains active/,
    );
  } finally {
    // This pure control never starts a child. Only its exact private temp files exist.
    fs.rmSync(root, { recursive: true });
  }
});
