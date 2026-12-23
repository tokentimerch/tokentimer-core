"use strict";
// Operator acceptance on a disposable domain member: verified archive -> real
// default-root installer -> local policy -> browser profile -> worker -> TLS.
// SQL creates only the isolated login/workspace; certificate state is observed,
// never inserted or advanced by the journey. Native keys survive until VM teardown.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const net = require("node:net");
const { spawnSync } = require("node:child_process");
const { extractVerified, verifyInstalled, verifyBundledArchive, verifyBundledRuntimeEvidence, digest, ADCS_ACCEPTANCE_SCENARIOS, WINDOWS_INSTALL_ROOTS } = require("../../scripts/certops-agent-package");
const { createHostGate } = require("../../packages/agent/scripts/host-gate");
const { createApiFixture } = require("./helpers/certops-api-fixture");
const browserJourney = require("./helpers/certops-adcs-browser-journey");
const { applyRestrictivePermissions } = require("../../packages/agent/src/platform");
function command(file, args, additions = {}) {
  const env = { ...process.env, ...additions };
  if (path.basename(file).toLowerCase() === "powershell.exe") {
    for (const key of Object.keys(env)) if (key.toLowerCase() === "psmodulepath") delete env[key];
  }
  const result = spawnSync(file, args, { encoding: "utf8", windowsHide: true, timeout: 180000, env });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${path.basename(file)} failed (${result.status}); private output withheld`);
  return result.stdout.trim();
}
const ps = source => command("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop';${source}`]);
async function until(check, timeout = 240000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) { const value = await check(); if (value) return value; await new Promise(resolve => setTimeout(resolve, 500)); }
  throw new Error("Operator acceptance condition timed out");
}
test("AD CS operator journey uses the verified package and documented installer", { timeout: 1200000 }, async () => {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  const runtime = JSON.parse(fs.readFileSync("C:\\ttqualification\\runtime.json", "utf8"));
  const artifact = JSON.parse(fs.readFileSync(runtime.agentPackageReceipt, "utf8"));
  assert.equal(artifact.candidateSha, process.env.GITHUB_SHA);
  const bundled = process.env.CERTOPS_EXPECT_BUNDLED_WINDOWS_RUNTIME === "1";
  if (!bundled) assert.equal(artifact.archiveKind, undefined);
  if (bundled) {
    assert.equal(artifact.archiveKind, "windows-bundled-amd64");
    assert.equal(path.basename(runtime.agentPackage), artifact.archive);
  }
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "certops-domain-adcs-package-"));
  applyRestrictivePermissions(workDir, { kind: "directory" });
  // A private TEMP directory under a user-writable ancestor is insufficient
  // for the installer's bundled-runtime tree checks.
  const extractionParent = bundled
    ? fs.mkdtempSync(path.join(ps("[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)"), "TokenTimer-AdcsFixture-"))
    : workDir;
  if (bundled) applyRestrictivePermissions(extractionParent, { kind: "directory" });
  const installedRoot = WINDOWS_INSTALL_ROOTS[bundled ? "bundled" : "generic"], configDir = path.join(installedRoot, "state");
  for (const root of Object.values(WINDOWS_INSTALL_ROOTS)) assert.equal(fs.existsSync(root), false, "Refuse any pre-existing canonical installation");
  assert.notEqual(spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status, 0);
  const fixture = await createApiFixture(process.env.CERTOPS_ADCS_API_URL);
  const readonlyFixture = { ...fixture, pool: { query(sql, args) {
    assert.match(sql, /^\s*SELECT\b/i, "Acceptance certificate state must be observation-only");
    return fixture.pool.query(sql, args);
  } } };
  const gate = createHostGate({ suite: "adcs-package-operator-acceptance", strict: true,
    reportPath: "C:\\ttqualification\\adcs-package-acceptance.json", candidateSha: artifact.candidateSha,
    requiredCapabilities: ["disposable-domain", "candidate-package"],
    probeCapabilities: async () => ({ "disposable-domain": { available: ps("(Get-CimInstance Win32_ComputerSystem).Domain") === "lab.certops.test" }, "candidate-package": { available: digest(runtime.agentPackage) === artifact.sha256 } }) });
  Object.assign(gate.report, { qualificationStatus: "not-qualified", buildMode: artifact.buildMode,
    windowsPackage: bundled ? "bundled" : "generic", packageSha256: artifact.sha256, operatorRunbooks: ["docs/certops/agent/install-windows.md", "docs/certops/agent/adcs.md"],
    certificateDatabaseInjection: false, workerDriven: true, publishedReleaseQualified: false });
  const ownedEnrollmentIds = [], ownedThumbprints = new Set(), ownedBrowserResources = [], ownedBrowserPreflightJobIds = [], ownedTlsProbes = [];
  const run = crypto.randomBytes(5).toString("hex"), site = `TTADCS-${run}-rsa2048`, domain = `certops-adcs-${run}-rsa2048.example.test`;
  const port = await new Promise(resolve => { const server = net.createServer(); server.listen(0, "127.0.0.1", () => { const value = server.address().port; server.close(() => resolve(value)); }); });
  const api = `/api/v1/workspaces/${fixture.workspaceId}/certops`;
  let packageRoot, files, credential, installed = false, siteOwned = false, primary, stage = "package-install";
  await gate.preflight();
  try {
    await gate.scenario("adcs-package-native-server-language-and-system-identity",async()=>{
      const version=process.env.CERTOPS_WINDOWS_VERSION,language=process.env.CERTOPS_WINDOWS_LANGUAGE;
      assert.ok(["2019","2022","2025"].includes(version));assert.equal(runtime.windowsVersion,version);
      assert.ok(["en-US","de-DE","fr-FR"].includes(language));
      const native=JSON.parse(ps(`$os=Get-CimInstance Win32_OperatingSystem;@{build=[string]$os.BuildNumber;productType=[string]$os.ProductType;uiCulture=(Get-UICulture).Name;systemLocale=(Get-WinSystemLocale).Name;identitySid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;domain=(Get-CimInstance Win32_ComputerSystem).Domain;installedDisplayResources=[bool](Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\MUI\\UILanguages\\${language}')}|ConvertTo-Json -Compress`));
      assert.equal(native.build,{"2019":"17763","2022":"20348","2025":"26100"}[version]);assert.equal(native.productType,"3");
      assert.equal(native.uiCulture,language);assert.equal(native.systemLocale,language);assert.equal(native.identitySid,"S-1-5-18");
      assert.equal(native.domain,"lab.certops.test");assert.equal(native.installedDisplayResources,true);
      gate.report.nativeEnvironment={...native,osFamily:"windows",windowsVersion:version,language,measurement:"native"};
    });
    await gate.scenario("adcs-package-checksum-and-extraction", async () => {
      ({ root: packageRoot, files } = extractVerified({ tarball: runtime.agentPackage, expectedSha256: artifact.sha256, destination: path.join(extractionParent, "extracted") }));
      if (bundled) verifyBundledArchive(packageRoot, files, artifact);
    });
    const installer = path.join(packageRoot, "scripts/install-agent.ps1");
    await gate.scenario("adcs-package-documented-default-root-install", async () => {
      const bootstrap = await fixture.request(`${api}/agent-bootstrap-tokens`, "POST", { name: "Package acceptance", expiresAt: new Date(Date.now() + 3600000).toISOString() });
      assert.equal(bootstrap.status, 201);
      const args = ["-NoProfile", "-NonInteractive", "-File", installer, "--api-url", process.env.CERTOPS_ADCS_API_URL, "--workspace-id", fixture.workspaceId, "--ca-bundle", "C:\\ttqualification\\api-public.pem"];
      command("powershell.exe", [...args, "--dry-run"]);
      assert.equal(fs.existsSync(installedRoot), false, "Installer dry run must not create the installation");
      installed = true; // Retain cleanup responsibility even if installation fails halfway.
      command("powershell.exe", args, { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: bootstrap.body.plaintextToken });
      verifyInstalled(files, path.join(installedRoot, "app"));
      await until(async () => (await fixture.request(`${api}/agents`)).body.items?.some(row => row.lastSeenAt));
      assert.equal(ps("(Get-Service TokenTimerAgent).Status"), "Running");
      if (bundled) {
        const evidence = JSON.parse(ps(`$s=Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'";if(!$s -or $s.State -ne 'Running'){throw 'agent service unavailable'};$children=@(Get-CimInstance Win32_Process | Where-Object {$_.ParentProcessId -eq $s.ProcessId -and $_.Name -ieq 'node.exe'});$childPath=if($children.Count -eq 1){$children[0].ExecutablePath}else{$null};$hash=if($childPath){(Get-FileHash -LiteralPath $childPath -Algorithm SHA256).Hash}else{$null};@{serviceAccount=$s.StartName;childCount=$children.Count;childPath=$childPath;childSha256=$hash}|ConvertTo-Json -Compress`));
        verifyBundledRuntimeEvidence(evidence, artifact);
        gate.report.bundledRuntime = evidence;
      }
    });
    const agentRow = await until(async () => (await fixture.request(`${api}/agents`)).body.items?.[0]);
    const settingsFile = path.join(configDir, "config.json"), settings = JSON.parse(fs.readFileSync(settingsFile, "utf8"));
    credential = fs.readFileSync(path.join(configDir, "credential"));
    await gate.scenario("adcs-package-local-policy-and-signed-dry-run", async () => {
      Object.assign(settings, { heartbeatIntervalMs: 5000, pollIntervalMs: 2000,
        windowsDiscovery: { enabled: true, intervalMs: 5000, stores: ["My"] }, declaredTargetSelectors: [domain],
        execution: { enabled: true, dryRun: true }, policy: { allowedPaths: [workDir], allowedCommands: {}, allowedCaEndpoints: [], allowedDnsZones: [], allowedDnsProviders: [] },
        adcs: { enrollmentRules: ["TTQualificationRSAShort","TTQualificationPending"].map(template=>({ caConfig: "tt-ca.lab.certops.test\\TTQualificationRoot", template, dnsScopes: ["example.test"], keyAlgorithms: ["rsa"], operatorAttested: false })) } });
      fs.writeFileSync(settingsFile, JSON.stringify(settings)); applyRestrictivePermissions(settingsFile);
      ps("Restart-Service TokenTimerAgent -Force");
      const created = await fixture.request(`${api}/jobs`, "POST", { operation: "noop", mode: "dry_run", assignedAgentId: agentRow.id });
      assert.equal(created.status, 201);
      assert.equal(created.body.job.payload.mode, "dry_run", "Public API must retain the signed preview mode");
      await until(async () => (await fixture.request(`${api}/jobs/${created.body.job.id}`)).body.job?.status === "dry_run_complete");
      settings.execution.dryRun = false;
      fs.writeFileSync(settingsFile, JSON.stringify(settings)); applyRestrictivePermissions(settingsFile);
      ps("Restart-Service TokenTimerAgent -Force");
      assert.deepEqual(fs.readFileSync(path.join(configDir, "credential")), credential);
    });
    stage = "existing-iis-certificate";
    // Existing IIS content is an operator prerequisite, not a fabricated managed
    // source. The agent must discover it before the browser can attach a profile.
    const seed = JSON.parse(ps(`Import-Module WebAdministration;$c=New-SelfSignedCertificate -DnsName '${domain}' -CertStoreLocation Cert:\\LocalMachine\\My -NotAfter (Get-Date).AddDays(1);New-Website -Name '${site}' -PhysicalPath '${workDir.replace(/'/g,"''")}' -Port ${port}|Out-Null;Remove-WebBinding -Name '${site}' -Protocol http;New-WebBinding -Name '${site}' -Protocol https -Port ${port} -HostHeader '${domain}' -SslFlags 1;(Get-WebBinding -Name '${site}' -Protocol https).AddSslCertificate($c.Thumbprint,'My');@{pem=[Convert]::ToBase64String($c.RawData);thumb=$c.Thumbprint}|ConvertTo-Json -Compress`));
    siteOwned = true;
    ownedThumbprints.add(seed.thumb);
    // Domain trust can expose multiple same-name roots. Export the active CA
    // certificate through its authenticated endpoint and match exact DER.
    stage = "active-ca-trust";
    const caFile = path.join(workDir, "active-ca.cer");
    command("certutil.exe", ["-f", "-config", "tt-ca.lab.certops.test\\TTQualificationRoot", "-ca.cert", caFile]);
    const ca = new crypto.X509Certificate(fs.readFileSync(caFile));
    assert.equal(ca.ca, true); assert.equal(ca.verify(ca.publicKey), true);
    const caDer = ca.raw.toString("base64"), caThumb = ca.fingerprint.replace(/:/g, "");
    assert.equal(ps(`$roots=@(Get-ChildItem Cert:\\LocalMachine\\Root|Where-Object Thumbprint -eq '${caThumb}');if($roots.Count -lt 1){throw 'Active CA root is not trusted'};foreach($root in $roots){if([Convert]::ToBase64String($root.RawData) -ne '${caDer}'){throw 'Active CA trust bytes mismatch'}};'trusted-active-ca'`), "trusted-active-ca");
    const authority = { keySha256: crypto.createHash("sha256").update(ca.publicKey.export({ type: "spki", format: "der" })).digest("hex"), certificateB64:caDer, thumbprintSha1:caThumb, notBefore:ca.validFrom, notAfter:ca.validTo };
    stage = "browser-journey";
    await browserJourney.qualifyAdcsBrowserJourney({ gate, fixture: readonlyFixture, api, agentRowId: agentRow.id, configDir, workDir, run,
      renewalFixture: { item: { id: "rsa2048", domain }, site, port, authority }, until, workerDriven: true,
      jobFinished: id => until(async () => { const row = (await fixture.request(`${api}/jobs/${id}`)).body.job; assert.ok(!["failed", "rejected", "cancelled"].includes(row?.status)); return row?.status === "succeeded"; }),
      ps, command, tlsAuthority: () => [ca.toString(), new crypto.X509Certificate(Buffer.from(seed.pem, "base64")).toString()],
      ownedEnrollmentIds, ownedThumbprints, ownedBrowserResources, ownedBrowserPreflightJobIds, ownedTlsProbes });
    stage = "manager-approved-worker-continuation";
    await require("./helpers/certops-adcs-package-pending").qualifyPackagePending({gate,fixture:readonlyFixture,api,agentRowId:agentRow.id,configDir,domain,site,port,authority:ca,until,command,ownedEnrollmentIds,ownedThumbprints});
    await gate.scenario("adcs-package-service-restart-preserves-custody", async () => {
      ps("Restart-Service TokenTimerAgent -Force");
      assert.deepEqual(fs.readFileSync(path.join(configDir, "credential")), credential);
      verifyInstalled(files, path.join(installedRoot, "app"));
      assert.equal(ps("(Get-Service TokenTimerAgent).Status"), "Running");
    });
  } catch (error) {
    primary = error;
    // Keep a bounded diagnostic even when strict finalization reports missing
    // scenarios. Never persist arbitrary native output, URLs or error bodies.
    gate.report.failureStage = stage;
    gate.report.failureCode = /^[A-Z0-9_]{1,64}$/.test(error?.code || "") ? error.code : "UNCLASSIFIED";
    throw error;
  }
  finally {
    let cleanup = "passed";
    try {
      for (const probe of ownedTlsProbes) await probe.drain();
      for (const browser of ownedBrowserResources) await browser.close();
      if (installed && packageRoot) await gate.scenario("adcs-package-documented-uninstall-preserves-state", async () => {
        command("powershell.exe", ["-NoProfile", "-NonInteractive", "-File", path.join(packageRoot, "scripts/install-agent.ps1"), "--uninstall"]);
        assert.notEqual(spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status, 0);
        assert.equal(fs.existsSync(path.join(installedRoot, "app")), false);
        if (credential) assert.deepEqual(fs.readFileSync(path.join(configDir, "credential")), credential);
      });
      if (siteOwned) ps(`Import-Module WebAdministration;Remove-Website -Name '${site}'`);
      await fixture.cleanup();
      // The documented uninstall preserves custody state. Do not delete a key
      // or erase its journal; the outer workflow destroys this whole owned VM.
    } catch (error) { cleanup = "failed"; if (!primary) throw error; }
    finally { await gate.finish({ cleanup: { status: cleanup }, requiredScenarios: ADCS_ACCEPTANCE_SCENARIOS }); }
  }
});
