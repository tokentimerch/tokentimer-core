"use strict";

// Produce one disposable test beside the pinned Core IIS journey. All product
// files, the installer, the CNG probes and the token client stay intact.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
const { Script } = require("node:vm");
const coreSha = "bf87d2a0d1c8a058087c6eed33d28c2bb446269e";
const destination = "scripts/automation-iis-trial.js";
const path = require("node:path");
const branch = "refs/heads/test/automation-generic-024-1284";

function verifyTrial(env, head, trial, parent) {
  assert.equal(env.GITHUB_REPOSITORY, "tokentimerch/tokentimer-core");
  assert.equal(env.GITHUB_REF, branch);
  assert.equal(env.GITHUB_EVENT_NAME, "push");
  assert.equal(env.GITHUB_ACTIONS, "true");
  assert.equal(env.RUNNER_ENVIRONMENT, "github-hosted");
  assert.equal(env.RUNNER_OS, "Windows");
  assert.equal(env.CERTOPS_WINDOWS_PACKAGE, "generic");
  assert.equal(env.TT_TRIAL_CORE_SHA, coreSha);
  assert.equal(head, coreSha);
  assert.match(trial, /^[a-f0-9]{40}$/);
  assert.equal(env.GITHUB_SHA, trial);
  assert.equal(parent, trial + " " + coreSha, "Expected a single test commit directly on the pinned source");
}

// Same generic packer and host checks as tests/e2e/windows-real-journey.js.
// Derive the per-file witness on this runner before the independent installation extraction.
function inspectGeneric(candidate, packed, unpacked) {
  const { verifyArchiveDigest, verifyPeArchitecture } = require(path.resolve("packages/agent/scripts/host/package-fixture"));
  const { tarballPath, checksumPath, version, windowsArchives } = packed;
  assert.deepEqual(windowsArchives, []);
  assert.equal(version, require(path.resolve("packages/agent/package.json")).version);
  const archive = verifyArchiveDigest(tarballPath, checksumPath);
  assert.equal(path.basename(tarballPath), "tokentimer-agent-" + version + ".tgz");
  const pkg = path.join(unpacked, "package");
  const manifest = JSON.parse(fs.readFileSync(path.join(pkg, "package.json"), "utf8"));
  assert.equal(manifest.name, "@tokentimer/agent");
  assert.equal(manifest.version, version);
  assert.ok(!("windowsBundledRuntime" in manifest) && !fs.existsSync(path.join(pkg, "runtime")));
  verifyPeArchitecture(path.join(pkg, "bin/tokentimer-agent-host-amd64.exe"), 0x8664);
  const files = [];
  for (const file of fs.readdirSync(unpacked, { recursive: true })) {
    const full = path.join(unpacked, file);
    const st = fs.lstatSync(full);
    if (st.isDirectory()) continue;
    assert.ok(st.isFile() && !/(^|[\\/])node\.exe$/i.test(file));
    files.push({ path: file.split(path.sep).join("/"), sha256: crypto.hash("sha256", fs.readFileSync(full)) });
  }
  const inventory = { version, sourceCommit: coreSha, archive: { sha256: archive }, files };
  fs.writeFileSync(path.join(candidate, "generic-inventory.json"), JSON.stringify(inventory), { flag: "wx" });
  return inventory;
}

function packGeneric() {
  const candidate = path.join(process.env.RUNNER_TEMP, "candidate");
  fs.mkdirSync(candidate);
  const packed = require(path.resolve("packages/agent/scripts/pack-release")).main(["--out-dir", candidate]);
  const unpacked = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, "generic-witness-"));
  execFileSync(path.join(process.env.SystemRoot, "System32", "tar.exe"), ["-xzf", packed.tarballPath, "-C", unpacked]);
  inspectGeneric(candidate, packed, unpacked);
}

function pinnedFile(file, digest) {
  const source = fs.readFileSync(file, "utf8").replaceAll("\r\n", "\n");
  assert.equal(crypto.createHash("sha256").update(source).digest("hex"), digest, file);
  return source;
}

function generate() {
  let source = pinnedFile("scripts/windows-bundle-acme-iis.js",
    "62a68a575c096e549c70a0cfd1abdff4d71a46b1ff4cd8ad2e07a3ae43d2093b");
  pinnedFile("tests/e2e/http01-webroot/automation-renewal.js",
    "9bae300d046a4abdd3e7aa52c07ebac3f5dc656278f338ce046cd37ea080a4e5");
  function replace(old, revised) {
    assert.equal(source.split(old).length, 2, "Unexpected IIS test anchor: " + old.slice(0, 80));
    source = source.replace(old, () => revised);
  }
  replace("const root = path.resolve", `const { renewByToken } = require("../tests/e2e/http01-webroot/automation-renewal");
const { TT_TRIAL_EDITION: edition, TT_TRIAL_CORE_SHA: coreSha, TT_TRIAL_EDITION_SHA: editionSha } = process.env;
const root = path.resolve`);

  replace('  const api = await startApi();\n  owned.stopApi = api.stop;', `  report.stage = "api";
  const api = await startApi();
  owned.stopApi = () => api.stop();
  assert.equal(new URL(api.url).hostname, "127.0.0.1");
  report.stage = "users";`);
  replace('const installRoot = path.join(process.env.ProgramFiles || "", "TokenTimerAgent");',
    'const installRoot = path.join(process.env.ProgramData, "TokenTimerAgent");');
  replace('const bundledNode = path.join(installRoot, "app", "runtime", "amd64", "node.exe");',
    'const { stageQualificationNode } = require("../tests/e2e/helpers/certops-windows-installed-paths");');
  replace('"windows-bundle-acme-iis.ps1"', '"automation-iis-trial.ps1"');
  replace('  if (output.length) console.log(output.join("\\n"));', '  // Do not forward the installer transcript.');
  replace('name: "Bundled package"', 'name: "Generic package"');
  replace('  windows("install",', `  report.stage = "install";
  const hostNode = stageQualificationNode(work);
  windows("install",`);
  replace('  assert.equal(started.nodePath.toLowerCase(), bundledNode.toLowerCase());', `  assert.equal(started.nodePath.toLowerCase(), hostNode.executable.toLowerCase());
  assert.equal(started.nodeSha256, crypto.hash("sha256", fs.readFileSync(process.execPath)));`);
  replace('  report.agent = { ...ended, testNodePath: process.execPath, sameProcessSinceConfiguration: true };',
    '  report.agent = { state: ended.state, account: ended.account, nodeSha256: ended.nodeSha256, externalNode: true, sameProcessSinceConfiguration: true };');
  replace("  const bootstrap = await request", `  const reviewer = await createApiFixture(api.url);
  owned.reviewer = reviewer;
  assert.notEqual(fixture.userId, reviewer.userId);
  await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,'workspace_manager')",
    [workspaceId, reviewer.userId]);
  await pool.query("UPDATE workspaces SET certops_require_approval_always=false WHERE id=$1", [workspaceId]);
  report.stage = "bootstrap";
  const bootstrap = await request`);
  replace("  const issue = buildPublicWindowsIssue", '  report.stage = "issue";\n  const issue = buildPublicWindowsIssue');
  replace("    return { ...describe(certificate), key };", `    const fingerprintSha256 = crypto.createHash("sha256").update(certificate.raw).digest("hex");
    const inventory = await pool.query("SELECT fingerprint_sha256 FROM managed_certificates WHERE workspace_id=$1 AND id=$2",
      [workspaceId, created.body.job.subjectId]);
    assert.equal(inventory.rows[0].fingerprint_sha256.replaceAll(":", "").toLowerCase(), fingerprintSha256);
    return { ...describe(certificate), fingerprintSha256, key };`);
  const scheduler = source.slice(source.indexOf("  // The scheduler decides"), source.indexOf("  assert.deepEqual(await witnessState()"));
  assert.ok(scheduler.includes("await sweep(worker"));
  replace(scheduler, `  report.stage = "scheduler";
  await delay(1100);
` + scheduler.trimEnd() + `

  // Require a second human session for the token request. No synthetic job,
  // trust material or clock is substituted for an actual deployment.
  report.stage = "token-request";
  const previous = (report.renewal || report.issue).certificate;
  const certificateId = created.body.job.subjectId;
  await pool.query("UPDATE workspaces SET certops_require_approval_always=true WHERE id=$1", [workspaceId]);
  await delay(1100);
  let job;
  const jobId = await renewByToken({
    origin: api.url, owner: fixture, reviewer, certificateId,
    finishedJob: async id => {
      report.stage = "token-job";
      job = await finished("automation token renewal", id);
      assert.equal(job.operation, "renew");
      assert.equal(job.source, "api");
      report.stage = "token-status";
      return job;
    },
  });
  report.stage = "token-evidence";
  const approved = await pool.query(
    "SELECT approved_by_user_id,mode FROM certificate_jobs WHERE workspace_id=$1 AND id=$2 AND subject_id=$3",
    [workspaceId, jobId, String(certificateId)]);
  assert.equal(approved.rowCount, 1);
  assert.equal(String(approved.rows[0].approved_by_user_id), String(reviewer.userId));
  assert.equal(approved.rows[0].mode, "real");
  report.stage = "token-deployment";
  const certificate = await deployed();
  for (const field of ["serial", "thumbprint", "publicKeySha256", "fingerprintSha256"]) {
    assert.notEqual(certificate[field], previous[field], "Token renewal retained " + field);
    assert.notEqual(certificate[field], report.issue.certificate[field], "Token renewal reused original " + field);
  }
  report.tokenRenewal = {
    job: { ...job, id: jobId, claimedByInstalledAgent: true, mode: approved.rows[0].mode }, certificate,
    replayed: true, selfApprovalDenied: true, independentApproval: true,
    tokenStatus: "succeeded", auditEventCount: 1, tokenRevoked: true,
  };
  report.stage = "witness-and-service";
`);
  replace("  await attempt(() => owned.stopApi?.());", `  await attempt(() => owned.reviewer?.cleanup());
  await attempt(() => owned.stopApi?.());`);
  replace("  const report = {", `  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1");
  assert.equal(process.env.CERTOPS_CSR_DISPOSABLE_STACK, "1");
  assert.equal(args.unsigned, true, "This trial accepts unsigned generic packages only");
  assert.equal(coreSha, "` + coreSha + `");
  assert.equal(args["source-commit"], coreSha);
  assert.equal(edition, "core");
  assert.equal(editionSha, coreSha);
  assert.equal(process.env.CERTOPS_WINDOWS_PACKAGE, "generic");
  assert.equal(process.env.GITHUB_REF, "` + branch + `");
  const report = {
    coreSha, editionSha, edition, packageType: "generic", trialSha: process.env.GITHUB_SHA,
    stage: "prepare", cleanup: false,`);
  replace('kind: "windows-bundled-agent-acme-iis"', 'kind: "windows-generic-agent-acme-iis-automation-token"');
  replace("      await cleanup(owned).catch(error => errors.push(error));", `      if (!errors.length) report.stage = "cleanup";
      await cleanup(owned).then(() => { report.cleanup = true; }, error => errors.push(error));`);
  replace('    report.status = "passed";', '    report.stage = "complete";\n    report.status = "passed";');
  // Error objects may contain HTTP request bodies, child output or credentials.
  // Emit fixed filenames and numeric source locations only.
  replace("  console.error(error);", `  const failure = error.errors?.[0] || error;
  const locations = String(failure.stack || "").match(/(?:automation-iis-trial|automation-renewal|certops-api-fixture)\\.[cm]?js:\\d+:\\d+/g) || [];
  console.error("Windows automation trial failed", locations.slice(0, 4));`);
  new Script(source, { filename: destination });
  return source;
}

function generatePs() {
  pinnedFile("scripts/windows-bundle-acceptance.ps1", "1e15ae25b0d220c3a4fcd7e2bf19d8e7fdd8dcc181925724eec8aa5ae9bdf1eb");
  let ps = pinnedFile("scripts/windows-bundle-acme-iis.ps1", "c104e9f33d3d42c3047f99bea64c1dd6681441159cca995939471543fdcd8d0f");
  function swap(old, updated) {
    assert.equal(ps.split(old).length, 2, "Unexpected probe anchor: " + old.slice(0, 80));
    ps = ps.replace(old, () => updated);
  }
  swap("$installRoot = Join-Path $env:ProgramFiles 'TokenTimerAgent'", String.raw`if (-not $UnsignedTest -or $env:CERTOPS_WINDOWS_PACKAGE -cne 'generic') { throw 'Unsigned generic trial only' }
if ($env:GITHUB_REF -cne 'refs/heads/test/automation-generic-024-1284' -or $SourceCommit -cne $env:TT_TRIAL_CORE_SHA -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_ACTIONS -cne 'true') { throw 'Unexpected trial runner' }
$archiveName = "tokentimer-agent-$Version.tgz"
$assetNames = [ordered]@{ archive = $archiveName; checksum = "$archiveName.sha256"; inventory = 'generic-inventory.json' }
$installRoot = Join-Path $env:ProgramData 'TokenTimerAgent'
if ($installRoot -ine 'C:\ProgramData\TokenTimerAgent' -or $WorkDirectory -notmatch '^C:\\Program Files\\TokenTimerAgentAcmeIis-[0-9a-f]{12}$') { throw 'Unexpected trial directories' }
$externalNode = Join-Path $WorkDirectory 'node.exe'

function Assert-AgentRunning {
    $service = Get-AgentService
    $hostExe = "$appRoot\bin\tokentimer-agent-host-amd64.exe"
    if (-not $service -or $service.State -ne 'Running' -or $service.StartName -ne 'LocalSystem') { throw 'Expected a running LocalSystem service' }
    if (-not $service.PathName.StartsWith(('"' + $hostExe + '" '), [StringComparison]::OrdinalIgnoreCase) -or
        $service.PathName.IndexOf(('"' + $externalNode + '"'), [StringComparison]::OrdinalIgnoreCase) -lt 0) { throw 'Unexpected service command paths' }
    if ((Get-Sha256 $hostExe) -cne (Get-Sha256 "$package\bin\tokentimer-agent-host-amd64.exe")) { throw 'Unexpected service binary' }
    $child = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($service.ProcessId)" | Where-Object { $_.Name -eq 'node.exe' })
    if ($child.Count -ne 1 -or $child[0].ExecutablePath -ine $externalNode -or (Test-Path -LiteralPath "$appRoot\runtime")) { throw 'Expected one external Node.js process' }
}`);
  swap("        Assert-MachineUntouched", String.raw`        if ([int]$os.BuildNumber -notin 20348,26100) { throw 'Expected Server 2022 or 2025' }
        if (Test-Path -LiteralPath "$env:ProgramFiles\TokenTimerAgent") { throw 'An installation already exists' }
        Assert-MachineUntouched`);
  swap("$inventory.architecture -cne 'amd64' -or", "[string]::IsNullOrEmpty($inventory.archive.sha256) -or");
  swap("$inventory.sbom.sha256 -cne $assets.sbom", "$inventory.files.Count -lt 1");
  const checkStart = ps.indexOf("        if (-not $UnsignedTest) {");
  const checkEnd = ps.indexOf("        Import-Module WebAdministration", checkStart);
  assert.ok(checkStart > 0 && checkEnd > checkStart);
  swap(ps.slice(checkStart, checkEnd), String.raw`        if (Test-Path -LiteralPath "$package\runtime") { throw 'Unexpected packaged Node.js' }
`);
  swap("        $install = Invoke-Installer", String.raw`        $env:Path = "$WorkDirectory;$env:Path"
        if ((Get-Command node.exe -CommandType Application | Select-Object -First 1).Source -ine $externalNode) { throw 'Unexpected Node.js selection' }
        $install = Invoke-Installer`);
  swap('TT_WINDOWS_BUNDLE_DISPOSABLE_HOST -cne', 'CERTOPS_WINDOWS_DISPOSABLE_HOST -cne');
  swap('set TT_WINDOWS_BUNDLE_DISPOSABLE_HOST=1', 'set CERTOPS_WINDOWS_DISPOSABLE_HOST=1');
  return ps;
}

if (require.main === module) {
  const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();
  verifyTrial(process.env, git("rev-parse", "HEAD"), git("-C", "../harness", "rev-parse", "HEAD"),
    git("-C", "../harness", "rev-list", "--parents", "-1", "HEAD"));
  const source = generate();
  const probe = generatePs();
  fs.writeFileSync(destination, source, { flag: "wx" });
  fs.writeFileSync("scripts/automation-iis-trial.ps1", probe, { flag: "wx" });
  packGeneric();
}

module.exports = { generate, generatePs, inspectGeneric, verifyTrial };
