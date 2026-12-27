/*
 * Qualification notes: installed-unicode-paths
 * Shared setup, dispatch and evidence rules: .github/maintainers/certops/e2e-qualification.md.
 * Run genuine public signed ACME/CNG/IIS journey under exclusive root with spaces,é,[literal]; adapter
 * changes installer root and the fixture redirects ACME home/config-home to a protected root.
 * Independently decode SCM/live child via CommandLineToArgvW; require
 * exact host/Node/entry/state/SYSTEM ancestry and candidate bytes. Node retains external path. Bound
 * real claim/evidence/native custody/IIS/trusted TLS to registered agent; do not publish
 * paths/PIDs/argv/credentials. Historical upgrade runs separately first under ASCII root, completes
 * cleanup and saves qualification-results/historical-supporting-rsa-2048/; never patch historical
 * installer or substitute it for Unicode proof. Budgets native26m/producer28m/task32m/job45m. AST
 * filesystem regression uses actual copy/upgrade/uninstall literal branches and preserves
 * wildcard-lookalike sibling, without service/certificate operations.
 */
"use strict";
/** Real installed-service path qualification. The parent changes its owned
 * installer root and the fixture's ACME working paths before the real journey.
 * This is not canonical default-root or relocated-state qualification. Native
 * observations remain private; the public proof contains bounded facts only. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const PREFIX = "certops Windows-é-[literal]-";
const SCOPE = "installed-system-agent-unicode-spaces-literal-brackets-root";
const scenarioName = "windows-installed-unicode-spaces-literal-brackets";
// The installer with bundled Node.js accepts no other folder than this one.
const BUNDLED_ROOT_NAME = "TokenTimerAgent";
const BUNDLED_SCOPE = "installed-system-agent-bundled-node-program-files-root";
const bundledScenarioName = "windows-installed-bundled-node-program-files";
const FLAGS = Object.freeze([
  "ownedRootIdentityPreserved",
  "exactScmArgumentPaths",
  "actualSystemHostAndChild",
  "exactServiceConfigurationPath",
  "candidateEntryAndHostBytes",
  "actualSignedIssuance",
  "claimBoundResultEvidence",
  "actualCngIisTrustedTls",
]);
const REQUIRED_SOURCES = Object.freeze([
  "tests/e2e/helpers/certops-windows-bundled-package.js",
  "tests/e2e/helpers/certops-windows-installed-paths.js",
  "tests/e2e/windows-real-journey.js",
  "scripts/certops-windows-e2e.js",
  "packages/agent/scripts/install-agent.ps1",
  "packages/agent/windows-service-host/main.go",
  "packages/agent/windows-service-host/host.go",
  "packages/agent/windows-service-host/service_windows.go",
  "packages/agent/src/config/index.js",
  "packages/agent/src/index.js",
  "apps/api/services/certops/agentDispatch.js",
]);
function identity(file) {
  const st = fs.lstatSync(file, { bigint: true });
  assert.ok(
    !st.isSymbolicLink() && st.ino > 0n,
    "Owned path identity required",
  );
  return `${st.dev}:${st.ino}`;
}
function createOwnedRoot(parent, historicalSupportingOnly = false) {
  assert.equal(typeof historicalSupportingOnly, "boolean");
  assert.ok(fs.lstatSync(parent).isDirectory());
  const root = fs.mkdtempSync(
    path.join(
      parent,
      historicalSupportingOnly ? "certops-historical-supporting-" : PREFIX,
    ),
  );
  return { root, identity: identity(root), historicalSupportingOnly };
}
// The installed journey needs a root whose ancestors, directories and package
// bytes are eligible for execution by the elevated generic installer.
function createProtectedOwnedRoot(powershell, installer, historicalSupportingOnly = false, { acmeScratch = false } = {}) {
  assert.equal(typeof historicalSupportingOnly, "boolean");
  assert.equal(typeof acmeScratch, "boolean");
  assert.ok(!acmeScratch || !historicalSupportingOnly);
  const prefix = acmeScratch ? "certops-acme-" : historicalSupportingOnly ? "certops-historical-supporting-" : PREFIX;
  const name = prefix + crypto.randomBytes(8).toString("hex");
  const root = createProtectedDirectory(powershell, installer, name,
    acmeScratch ? "($env:SystemDrive + '\\')" : "(Get-NativeProgramFiles)");
  return { root, identity: identity(root), historicalSupportingOnly, ...(acmeScratch ? { acmeScratch: true } : {}) };
}

// Creates a new folder with the access rules that the installer requires.
// `parent` is a PowerShell expression written in this repository.
function createProtectedDirectory(powershell, installer, name, parent = "(Get-NativeProgramFiles)") {
  const encode = (value) => Buffer.from(value, "utf8").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encode(installer) + "'))",
    "$name = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encode(name) + "'))",
    "$tokens = $null; $errors = $null",
    "$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)",
    "if ($errors.Count) { throw 'Install root prerequisites could not be read' }",
    "foreach ($functionName in @('Get-NativeProgramFiles', 'Get-UnlinkedInstallItem', 'Assert-TrustedInstallAccess', 'Assert-TrustedInstallAncestors', 'New-FreshInstallDirectoryNative')) {",
    "  $definition = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $functionName}, $false))",
    "  if ($definition.Count -ne 1) { throw 'Install root prerequisite is missing or ambiguous' }",
    "  . ([scriptblock]::Create($definition[0].Extent.Text))",
    "}",
    "$script:SystemSid = 'S-1-5-18'",
    "$script:AdministratorsSid = 'S-1-5-32-544'",
    "$script:TrustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'",
    "$root = Join-Path " + parent + " $name",
    "Assert-TrustedInstallAncestors -Path $root",
    "$security = [Security.AccessControl.DirectorySecurity]::new()",
    "$security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')",
    "New-FreshInstallDirectoryNative -Directory $root -Descriptor $security.GetSecurityDescriptorBinaryForm()",
    "Assert-TrustedInstallAccess -Path $root -MutationMask 0 -PackageRoot",
    "ConvertTo-Json -InputObject $root -Compress",
  ].join("\n");
  const root = JSON.parse(powershell(script));
  assert.ok(path.isAbsolute(root) && path.basename(root) === name && fs.lstatSync(root).isDirectory(),
    "Protected install fixture root must match the issued name");
  return root;
}

function stageQualificationNode(root, source = process.execPath) {
  const sourceStat = fs.lstatSync(source);
  assert.ok(sourceStat.isFile() && !sourceStat.isSymbolicLink(), "Expected the original workflow Node executable");
  const executable = path.join(root, "node.exe");
  const bytes = fs.readFileSync(source);
  // Write a new file so it inherits the protected fixture ACL, rather than
  // carrying ACLs from the workflow tool cache into the installation test.
  fs.writeFileSync(executable, bytes, { flag: "wx" });
  const stagedIdentity = identity(executable);
  const expected = crypto.hash("sha256", bytes);
  assert.equal(crypto.hash("sha256", fs.readFileSync(executable)), expected, "Qualification Node bytes changed while staging");
  return { executable, identity: stagedIdentity };
}

function qualificationNodeEnvironment(root, original) {
  const env = {};
  let pathValue = "";
  for (const [name, value] of Object.entries(original)) {
    if (name.toLowerCase() === "path") pathValue = value;
    else env[name] = value;
  }
  env.Path = pathValue ? root + path.win32.delimiter + pathValue : root;
  return env;
}

function spawnProtectedTestNode(args, options) {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1");
  const powershellPath = path.join(process.env.SystemRoot, "System32/WindowsPowerShell/v1.0/powershell.exe");
  const powershell = (script) => {
    const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toLowerCase() !== "psmodulepath"));
    const command = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); " + script;
    const result = spawnSync(powershellPath, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(command, "utf16le").toString("base64")],
      { encoding: "utf8", timeout: 60000, windowsHide: true, env });
    assert.equal(result.status, 0, "Protected qualification runtime check failed");
    return result.stdout.trim();
  };
  assert.equal(powershell("[Security.Principal.WindowsIdentity]::GetCurrent().IsSystem"), "True", "Protected qualification runtime requires LocalSystem");
  const repoInstaller = path.resolve(__dirname, "../../../packages/agent/scripts/install-agent.ps1");
  const owned = createProtectedOwnedRoot(powershell, repoInstaller);
  let staged;
  try {
    staged = stageQualificationNode(owned.root);
    return spawnSync(staged.executable, args, {
      ...options,
      env: qualificationNodeEnvironment(owned.root, options.env),
    });
  } finally {
    assertOwnedRoot(owned);
    if (staged) {
      const encoded = Buffer.from(staged.executable, "utf8").toString("base64");
      const released = powershell([
        "$node=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "'))",
        "$services=@(Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName.IndexOf($node,[StringComparison]::OrdinalIgnoreCase) -ge 0 })",
        "$children=@(Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | Where-Object { $_.ExecutablePath -ieq $node })",
        "$services.Count -eq 0 -and $children.Count -eq 0",
      ].join("; "));
      assert.equal(released, "True", "Preserve qualification Node while its service or process exists");
      assert.equal(identity(staged.executable), staged.identity, "Preserve changed qualification Node executable");
      fs.unlinkSync(staged.executable);
    }
    fs.rmdirSync(owned.root);
  }
}

// Called once the installer with bundled Node.js created its folder on a machine
// that had none.
function adoptBundledRoot(root) {
  assert.equal(path.basename(root), BUNDLED_ROOT_NAME);
  return { root, identity: identity(root), historicalSupportingOnly: false, bundled: true };
}
// The generic service runs the Node.js found during its installation, which is
// the one of this test. The other package brings its own.
function installedNode(receipt) {
  return receipt.bundled === true
    ? path.join(receipt.root, "app/runtime/amd64/node.exe")
    : process.execPath;
}
function installedService(receipt, configDir) {
  return {
    host: path.join(receipt.root, "app/bin/tokentimer-agent-host-amd64.exe"),
    node: installedNode(receipt),
    entry: path.join(receipt.root, "app/bin/tokentimer-agent.js"),
    config: configDir,
  };
}

function assertOwnedRoot(receipt) {
  assert.equal(typeof receipt?.historicalSupportingOnly, "boolean");
  const name = path.basename(receipt.root);
  assert.ok(
    receipt.bundled === true
      ? name === BUNDLED_ROOT_NAME
      : name.startsWith(
          receipt.acmeScratch === true
            ? "certops-acme-"
            : receipt.historicalSupportingOnly
              ? "certops-historical-supporting-"
              : PREFIX,
        ),
  );
  assert.equal(
    identity(receipt.root),
    receipt.identity,
    "Replaced owned path preserves state",
  );
  return true;
}
/** Await all supporting cleanup before current qualification. A failed first
 * subrun cannot start a second service, and the caller's environment is restored
 * even when current qualification fails. No native outcome is substituted. */
async function runHistoricalThenCurrent(run, environment = process.env) {
  assert.equal(typeof run, "function");
  const historical = environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE;
  assert.ok(typeof historical === "string" && historical.length > 0);
  await run(true);
  delete environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE;
  try {
    return await run(false);
  } finally {
    environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE = historical;
  }
}
// A job stores the certificate profile together with its identifier and name.
function jobRenewalProfile(row) {
  return {
    ...row.public_metadata.renewalProfile,
    profileId: String(row.id),
    profileName: row.name,
  };
}
// CommandLineToArgvW independently decodes actual SCM and live process command
// lines; substring matching cannot prove quoted argument custody.
function observationScript() {
  return `
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
if(-not ('CertOpsPathArgv' -as [type])){Add-Type @'
using System;using System.Runtime.InteropServices;
public static class CertOpsPathArgv {
[DllImport("shell32.dll",SetLastError=true)]static extern IntPtr CommandLineToArgvW([MarshalAs(UnmanagedType.LPWStr)]string c,out int n);
[DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
public static string[] Parse(string c){int n;IntPtr p=CommandLineToArgvW(c,out n);if(p==IntPtr.Zero)throw new Exception("argv unavailable");try{string[] a=new string[n];for(int i=0;i<n;i++)a[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));return a;}finally{LocalFree(p);}}}
'@}
$s=Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'" -ErrorAction Stop
if(!$s -or $s.State -cne 'Running' -or $s.ProcessId -le 0){throw 'Installed running service absent'}
$h=Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)" -ErrorAction Stop
$children=@(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($s.ProcessId)" -ErrorAction Stop)
if(!$h -or $children.Count -ne 1){throw 'Exact owned host child unavailable'}
$c=$children[0];$ho=Invoke-CimMethod -InputObject $h -MethodName GetOwnerSid;$co=Invoke-CimMethod -InputObject $c -MethodName GetOwnerSid
$e=@((Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\TokenTimerAgent' -Name Environment -ErrorAction Stop).Environment)
[pscustomobject]@{serviceArgs=@([CertOpsPathArgv]::Parse($s.PathName));hostExe=$h.ExecutablePath;hostId=[long]$h.ProcessId;hostCreation=[string]$h.CreationDate;hostSid=$ho.Sid;childArgs=@([CertOpsPathArgv]::Parse($c.CommandLine));childExe=$c.ExecutablePath;childId=[long]$c.ProcessId;childCreation=[string]$c.CreationDate;childSid=$co.Sid;parentId=[long]$c.ParentProcessId;environment=$e}|ConvertTo-Json -Depth 4 -Compress
`;
}
function validateObservation(value, expected) {
  const eq = (a, b) =>
    typeof a === "string" &&
    typeof b === "string" &&
    path.win32.normalize(a).toLowerCase() ===
      path.win32.normalize(b).toLowerCase();
  assert.ok(
    value && Array.isArray(value.serviceArgs) && value.serviceArgs.length === 3,
  );
  assert.ok(
    value.serviceArgs.every((v, i) =>
      eq(v, [expected.host, expected.node, expected.entry][i]),
    ),
    "Exact SCM argv required",
  );
  assert.ok(
    eq(value.hostExe, expected.host) && eq(value.childExe, expected.node),
    "Native executable identity differs",
  );
  assert.ok(
    Array.isArray(value.childArgs) &&
      value.childArgs.length === 2 &&
      eq(value.childArgs[0], expected.node) &&
      eq(value.childArgs[1], expected.entry),
    "Exact child argv required",
  );
  for (const k of ["hostId", "childId"])
    assert.ok(
      Number.isInteger(value[k]) && value[k] > 0 && value[k] <= 0xffffffff,
    );
  assert.notEqual(value.hostId, value.childId);
  assert.equal(value.parentId, value.hostId);
  for (const k of ["hostCreation", "childCreation"])
    assert.ok(
      typeof value[k] === "string" &&
        value[k].length > 0 &&
        value[k].length < 100,
    );
  assert.equal(value.hostSid, "S-1-5-18");
  assert.equal(value.childSid, "S-1-5-18");
  assert.ok(Array.isArray(value.environment));
  const configs = value.environment.filter((v) =>
    /^TOKENTIMER_AGENT_CONFIG_DIR=/i.test(v),
  );
  assert.ok(
    configs.length === 1 &&
      eq(configs[0].slice(configs[0].indexOf("=") + 1), expected.config),
    "Exact service state environment required",
  );
  assert.ok(
    !value.environment.some((v) =>
      /^TOKENTIMER_AGENT_BOOTSTRAP_TOKEN(?:_ID)?=/i.test(v),
    ),
    "Bootstrap secret must be scrubbed",
  );
  return true;
}
function verifyProof(value, scope = SCOPE) {
  assert.ok(
    value &&
      Object.keys(value).sort().join(",") ===
        ["scope", ...FLAGS].sort().join(","),
  );
  assert.equal(value.scope, scope);
  for (const flag of FLAGS) assert.equal(value[flag], true, flag);
  return true;
}
async function qualifyInstalledPaths({
  receipt,
  configDir,
  candidateRoot,
  ps,
  pool,
  workspaceId,
  jobId,
  agentId,
  publicIssuanceFacts,
}) {
  assert.equal(process.platform, "win32");
  assert.equal(
    receipt.historicalSupportingOnly,
    false,
    "Historical ASCII subrun cannot qualify Unicode paths",
  );
  assertOwnedRoot(receipt);
  assert.equal(path.resolve(configDir), path.join(receipt.root, "state"));
  const expected = installedService(receipt, configDir);
  validateObservation(JSON.parse(ps(observationScript())), expected);
  const hash = (file) =>
    crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  for (const relative of [
    "bin/tokentimer-agent-host-amd64.exe",
    "bin/tokentimer-agent.js",
    ...(receipt.bundled ? ["runtime/amd64/node.exe"] : []),
  ]) {
    const actual = path.join(receipt.root, "app", relative),
      source = path.join(candidateRoot, relative);
    identity(actual);
    identity(source);
    assert.equal(
      hash(actual),
      hash(source),
      "Installed candidate bytes differ",
    );
  }
  const row = (
    await pool.query(
      "SELECT j.status,j.operation,j.claim_id,j.claimed_by_agent_id,a.agent_id FROM certificate_jobs j JOIN certops_agents a ON a.id=j.claimed_by_agent_id AND a.workspace_id=j.workspace_id WHERE j.workspace_id=$1 AND j.id=$2",
      [workspaceId, jobId],
    )
  ).rows[0];
  assert.ok(
    row &&
      row.status === "succeeded" &&
      row.operation === "issue" &&
      row.agent_id === agentId &&
      /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(row.claim_id),
    "Actual same installed-agent issuance required",
  );
  assert.ok(
    (
      await pool.query(
        "SELECT 1 FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2",
        [workspaceId, jobId],
      )
    ).rows.length > 0,
    "Actual issuance result evidence required",
  );
  assert.equal(publicIssuanceFacts.nativeJobSucceeded, true);
  assert.equal(publicIssuanceFacts.nativeCngIisTrustedTlsVerified, true);
  assertOwnedRoot(receipt);
  const scope = receipt.bundled ? BUNDLED_SCOPE : SCOPE;
  const proof = {
    scope,
    ...Object.fromEntries(FLAGS.map((flag) => [flag, true])),
  };
  verifyProof(proof, scope);
  return proof;
}
module.exports = {
  PREFIX,
  SCOPE,
  BUNDLED_SCOPE,
  scenarioName,
  bundledScenarioName,
  FLAGS,
  REQUIRED_SOURCES,
  createOwnedRoot,
  createProtectedOwnedRoot,
  createProtectedDirectory,
  stageQualificationNode,
  qualificationNodeEnvironment,
  spawnProtectedTestNode,
  adoptBundledRoot,
  installedNode,
  installedService,
  assertOwnedRoot,
  runHistoricalThenCurrent,
  jobRenewalProfile,
  observationScript,
  validateObservation,
  verifyProof,
  qualifyInstalledPaths,
};
