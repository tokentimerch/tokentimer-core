"use strict";
// Exercise archive extraction and immutable installed bytes, not a mocked tar
// listing. The packaging regression in packages/agent covers the real Go files.
const { test } = require("node:test"), assert = require("node:assert/strict"), fs = require("node:fs"), os = require("node:os"), path = require("node:path"), { spawnSync } = require("node:child_process");
const { extractVerified, verifyInstalled, verifyBundledArchive, verifyBundledRuntimeEvidence, digest, verifyAdcsAcceptance, verifyOperatorScope, ADCS_ACCEPTANCE_SCENARIOS, WINDOWS_INSTALL_ROOTS } = require("./certops-agent-package");
const { RUNTIMES, VERSION: BUNDLED_NODE_VERSION } = require("../packages/agent/scripts/windows-runtime-package");
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "certops-package-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const file of ["package/bin/tokentimer-agent.js", "package/scripts/install-agent.ps1", "package/scripts/install-agent.sh", "package/package.json"]) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), file.endsWith("json") ? "{}" : "fixture-only");
  }
  const archive = path.join(root, "agent.tgz");
  assert.equal(spawnSync("tar", ["-czf", "agent.tgz", "package"], { cwd: root }).status, 0);
  return { root, archive };
}

test("bundled AD CS fixture requires the pinned runtime, metadata and license", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "certops-bundled-fixture-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, "runtime"));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ windowsBundledRuntime: true }));
  const manifest = { version: BUNDLED_NODE_VERSION, architecture: "amd64", path: "runtime/amd64/node.exe", sha256: RUNTIMES.amd64.sha256 };
  const manifestPath = path.join(root, "runtime", "manifest.json");
  fs.writeFileSync(manifestPath, JSON.stringify(manifest));
  const artifact = { archiveKind: "windows-bundled-amd64", runtimeNodeSha256: RUNTIMES.amd64.sha256 };
  const files = { "runtime/amd64/node.exe": RUNTIMES.amd64.sha256, "runtime/LICENSE": "a".repeat(64) };
  assert.equal(verifyBundledArchive(root, files, artifact), true);
  assert.throws(() => verifyBundledArchive(root, { ...files, "runtime/amd64/node.exe": "0".repeat(64) }, artifact));
  assert.throws(() => verifyBundledArchive(root, { "runtime/amd64/node.exe": RUNTIMES.amd64.sha256 }, artifact));
  fs.writeFileSync(manifestPath, JSON.stringify({ ...manifest, architecture: "arm64" }));
  assert.throws(() => verifyBundledArchive(root, files, artifact));
});

test("bundled AD CS receipt requires the real LocalSystem child and matching pinned bytes", () => {
  const artifact = { archiveKind: "windows-bundled-amd64", runtimeNodeSha256: RUNTIMES.amd64.sha256 };
  const evidence = { serviceAccount: "LocalSystem", childCount: 1, childPath: "C:\\Program Files\\TokenTimerAgent\\app\\runtime\\amd64\\node.exe", childSha256: RUNTIMES.amd64.sha256.toUpperCase() };
  assert.equal(verifyBundledRuntimeEvidence(evidence, artifact), true);
  for (const change of [
    { serviceAccount: "Other" },
    { childCount: 0 },
    { childPath: "C:\\Program Files\\nodejs\\node.exe" },
    { childPath: "C:\\ProgramData\\TokenTimerAgent\\app\\runtime\\amd64\\node.exe" },
    { childSha256: "0".repeat(64) },
  ]) {
    assert.throws(() => verifyBundledRuntimeEvidence({ ...evidence, ...change }, artifact));
  }
  assert.throws(() => verifyBundledRuntimeEvidence(evidence, { ...artifact, runtimeNodeSha256: "0".repeat(64) }));
});

test("AD CS package acceptance looks where the installer puts each Windows package", () => {
  const installer = fs.readFileSync(path.join(__dirname, "../packages/agent/scripts/install-agent.ps1"), "utf8");
  assert.ok(installer.includes(`$LegacyInstallRoot = "${WINDOWS_INSTALL_ROOTS.generic}"`));
  assert.ok(installer.includes("$BundledInstallRoot = Join-Path (Get-NativeProgramFiles) 'TokenTimerAgent'"));
  assert.ok(installer.includes("$InstallRoot = if ($script:RequiresBundledRuntime) { $BundledInstallRoot } else { $LegacyInstallRoot }"));
  assert.equal(WINDOWS_INSTALL_ROOTS.bundled, "C:\\Program Files\\TokenTimerAgent");
  const acceptance = fs.readFileSync(path.join(__dirname, "../tests/e2e/certops-adcs-package-acceptance.test.js"), "utf8");
  assert.match(acceptance, /installedRoot = WINDOWS_INSTALL_ROOTS\[bundled \? "bundled" : "generic"\]/);
  assert.doesNotMatch(acceptance, /TokenTimerAgent\\\\|ProgramData/);
});

test("AD CS package receipt rejects missing execution, skipped scenarios and release promotion", () => {
  const candidateSha = "a".repeat(40), artifact = { candidateSha, sha256: "b".repeat(64), buildMode: "qualification-only-not-release" };
  const report = {
    suite: "adcs-package-operator-acceptance", status: "passed", strict: true, windowsPackage: "generic",
    candidateSha, packageSha256: artifact.sha256, qualificationStatus: "not-qualified", buildMode: artifact.buildMode,
    publishedReleaseQualified: false, certificateDatabaseInjection: false, workerDriven: true,
    nativeEnvironment:{osFamily:"windows",productType:"3",windowsVersion:"2022",build:"20348",language:"en-US",uiCulture:"en-US",systemLocale:"en-US",identitySid:"S-1-5-18",domain:"lab.certops.test",installedDisplayResources:true,measurement:"native"},
    cleanup: { status: "passed" }, requiredScenarios: [...ADCS_ACCEPTANCE_SCENARIOS],
    packagePendingWorker: { scheduler: "deployed-production-runner", pollIntervalSeconds: 60,
      enrollmentId: "11111111-1111-4111-8111-111111111111", initialJobId: "22222222-2222-4222-8222-222222222222", continuationJobId: "33333333-3333-4333-8333-333333333333", requestId: "42",
      actualManagerApproval: true, claimBoundContinuation: true, originalCsrKeyAndSnapshotPreserved: true, trustedIisCutover: true, noSchedulerOrClockOverride: true },
    missingScenarios: [], missingCapabilities: [], scenarios: ADCS_ACCEPTANCE_SCENARIOS.map(id => ({ id, status: "passed" })),
  };
  const browser=require("../tests/e2e/helpers/certops-adcs-browser-journey");
  report.nativeBrowserAdcs={scope:browser.SCOPE,lifecycle:"renew-existing-inventory-not-first-issue-or-manual-job",scheduler:"production-maintenance-worker",browserEngine:"chromium",browserMutationCount:6,successfulEnrollments:1,fingerprints:["1".repeat(64),"2".repeat(64)],spkiFingerprints:["3".repeat(64),"4".repeat(64)],requestId:"41",...Object.fromEntries(["enrollmentId","jobId","profileId","issuerId"].map((field,i)=>[field,`${i+1}1111111-1111-4111-8111-111111111111`])),...Object.fromEntries(browser.FLAGS.map(flag=>[flag,true]))};
  assert.equal(verifyAdcsAcceptance(report, artifact, candidateSha), true);
  assert.throws(() => verifyAdcsAcceptance(report, artifact, candidateSha, true), /Expected|equal|actual/i);
  const bundledArtifact = { ...artifact, archiveKind: "windows-bundled-amd64", runtimeNodeSha256: RUNTIMES.amd64.sha256 };
  const bundledReport = { ...report, windowsPackage: "bundled", bundledRuntime: { serviceAccount: "LocalSystem", childCount: 1,
    childPath: `${WINDOWS_INSTALL_ROOTS.bundled}\\app\\runtime\\amd64\\node.exe`, childSha256: RUNTIMES.amd64.sha256 } };
  assert.equal(verifyAdcsAcceptance(bundledReport, bundledArtifact, candidateSha, true), true);
  // Neither package may pass under the name of the other.
  assert.throws(() => verifyAdcsAcceptance({ ...bundledReport, windowsPackage: "generic" }, bundledArtifact, candidateSha, true));
  assert.throws(() => verifyAdcsAcceptance({ ...report, windowsPackage: "bundled" }, artifact, candidateSha));
  const previousSha=process.env.GITHUB_SHA;
  try{
    process.env.GITHUB_SHA=candidateSha;
    const infrastructure={candidateSha,scope:"disposable-enterprise-adcs-infrastructure",qualificationScope:"operator-acceptance",windowsPackage:"generic",status:"provisioned-and-native-scenarios-completed",scenarioReport:"enterprise-adcs-package-acceptance.json",stages:["installed-language-verified","installed-language-verified","acceptance-worker-started","operator-package-acceptance-passed","acceptance-worker-stopped","operator-acceptance-only-completed-not-comprehensive"].map(value=>`CERTOPS_STAGE=${value}`)};
    assert.equal(verifyOperatorScope(infrastructure,report),true);
    assert.equal(verifyOperatorScope({...infrastructure,windowsPackage:"bundled"},bundledReport,"bundled"),true);
    assert.throws(()=>verifyOperatorScope(infrastructure,report,"bundled"));
    assert.throws(()=>verifyOperatorScope({...infrastructure,windowsPackage:"bundled"},report,"bundled"));
    assert.throws(()=>verifyOperatorScope(infrastructure,bundledReport));
    for(const mutate of [value=>{delete value.scope;},value=>{value.scope="other";},value=>{value.qualificationScope="comprehensive";},value=>{value.scenarioReport="enterprise-adcs-real.json";},value=>{value.stages.pop();},value=>{value.stages.shift();},value=>{value.stages.push("CERTOPS_STAGE=real-enterprise-adcs-tests-passed");}]){const invalid=structuredClone(infrastructure);mutate(invalid);assert.throws(()=>verifyOperatorScope(invalid,report));}
    const invalid=structuredClone(report);invalid.nativeEnvironment.language="fr-FR";assert.throws(()=>verifyOperatorScope(infrastructure,invalid));
    for(const mutate of [value=>{delete value.nativeBrowserAdcs;},value=>{value.nativeBrowserAdcs.scheduler="production-default-sweep-not-background-worker-loop";},value=>{value.nativeBrowserAdcs.nonexportableMachineCng=false;},value=>{value.nativeBrowserAdcs.nativeCaRequestMatched=false;},value=>{value.nativeBrowserAdcs.requestId="0";}]){const invalid=structuredClone(report);mutate(invalid);assert.throws(()=>verifyOperatorScope(infrastructure,invalid));assert.throws(()=>verifyAdcsAcceptance(invalid,artifact,candidateSha));}

    for(const mutate of [value=>{value.buildMode="release";},value=>{delete value.buildMode;},value=>{value.packageSha256="not-a-digest";},value=>{delete value.packageSha256;}]){const invalid=structuredClone(report);mutate(invalid);assert.throws(()=>verifyOperatorScope(infrastructure,invalid));}
  }finally{if(previousSha===undefined)delete process.env.GITHUB_SHA;else process.env.GITHUB_SHA=previousSha;}
  for (const change of [
    r => { r.scenarios.pop(); }, r => { r.scenarios[0].status = "skipped"; },
    r => { r.scenarios.push(r.scenarios[0]); }, r => { r.cleanup.status = "failed"; },
    r => { r.packageSha256 = "c".repeat(64); }, r => { r.workerDriven = false; },
    r => { r.certificateDatabaseInjection = true; }, r => { r.publishedReleaseQualified = true; },
    r => { r.missingCapabilities.push("adcs-enroll-v1"); }, r => { r.qualificationStatus = "qualified"; },
    r => { delete r.packagePendingWorker; }, r => { r.packagePendingWorker.noSchedulerOrClockOverride = false; },
    r => {delete r.nativeEnvironment;},r=>{r.nativeEnvironment.build="26100";},r=>{r.nativeEnvironment.uiCulture="fr-FR";},r=>{r.nativeEnvironment.systemLocale="de-DE";},r=>{r.nativeEnvironment.identitySid="S-1-5-21-1";},r=>{r.nativeEnvironment.productType="1";},r=>{r.nativeEnvironment.installedDisplayResources=false;},r=>{r.nativeEnvironment.measurement="simulated";},
  ]) {
    const invalid = structuredClone(report); change(invalid);
    assert.throws(() => verifyAdcsAcceptance(invalid, artifact, candidateSha));
  }
  assert.throws(() => verifyAdcsAcceptance(report, artifact, "d".repeat(40)));
});
test("operator-only provisioning rejects fault experiments before any Azure operation",()=>{
  for(const extra of [["-JournalPhaseExperiment","issued"],["-ResponseLossExperiment","1"]]){
    const result=spawnSync("pwsh",["-NoProfile","-NonInteractive","-File",path.resolve(__dirname,"../infra/certops-adcs/provision-lab.ps1"),"-ResourceGroup","tt-certops-123-1","-Location","swedencentral","-QualificationScope","operator-acceptance",...extra],{encoding:"utf8",windowsHide:true,timeout:15000});
    assert.ifError(result.error);assert.notEqual(result.status,0);assert.match(result.stdout+result.stderr,/Operator acceptance cannot include fault experiments/);
  }
});
test("a bundled package lab is refused outside its supported scopes before any Azure operation",()=>{
  const result=spawnSync("pwsh",["-NoProfile","-NonInteractive","-File",path.resolve(__dirname,"../infra/certops-adcs/provision-lab.ps1"),"-ResourceGroup","tt-certops-123-1","-Location","swedencentral","-BundledWindowsRuntime","1"],{encoding:"utf8",windowsHide:true,timeout:15000});
  assert.ifError(result.error);assert.notEqual(result.status,0);assert.match(result.stdout+result.stderr,/bundled Windows package requires operator acceptance/);
});
test("acceptance verifies archive checksum and all installed bytes, refusing tampering and added files", t => {
  const { root, archive } = fixture(t);
  assert.throws(() => extractVerified({ tarball: archive, expectedSha256: "0".repeat(64), destination: path.join(root, "bad") }));
  assert.equal(fs.existsSync(path.join(root, "bad")), false);
  const extracted = extractVerified({ tarball: archive, expectedSha256: digest(archive), destination: path.join(root, "extracted") });
  const installed = path.join(root, "installed"); fs.cpSync(extracted.root, installed, { recursive: true });
  assert.doesNotThrow(() => verifyInstalled(extracted.files, installed));
  fs.writeFileSync(path.join(installed, "unexpected.js"), "fixture-only");
  assert.throws(() => verifyInstalled(extracted.files, installed));
  fs.unlinkSync(path.join(installed, "unexpected.js"));
  fs.appendFileSync(path.join(installed, "bin/tokentimer-agent.js"), "tampered");
  assert.throws(() => verifyInstalled(extracted.files, installed));
});

test("archive replacement after checksum verification cannot change the extracted package", t => {
  const { root, archive } = fixture(t), expectedSha256 = digest(archive);
  fs.writeFileSync(path.join(root, "package/unverified.js"), "foreign fixture bytes");
  const foreign = path.join(root, "foreign.tgz");
  assert.equal(spawnSync("tar", ["-czf", "foreign.tgz", "package"], { cwd: root }).status, 0);
  const childProcess = require("node:child_process"), originalSpawn = childProcess.spawnSync;
  const modulePath = require.resolve("./certops-agent-package"), cached = require.cache[modulePath];
  let replaced = false;
  t.mock.method(childProcess, "spawnSync", (file, args, options) => {
    const result = originalSpawn(file, args, options);
    if (file === "tar" && args.includes("-tzf") && !replaced) {
      fs.copyFileSync(foreign, archive);
      replaced = true;
    }
    return result;
  });
  delete require.cache[modulePath];
  try {
    const fresh = require("./certops-agent-package");
    const extracted = fresh.extractVerified({ tarball: archive, expectedSha256, destination: path.join(root, "verified") });
    assert.equal(replaced, true);
    assert.notEqual(digest(archive), expectedSha256);
    assert.equal(Object.hasOwn(extracted.files, "unverified.js"), false);
  } finally {
    require.cache[modulePath] = cached;
    t.mock.restoreAll();
  }
});
test("acceptance refuses reused extraction roots and incomplete packages", t => {
  const { root, archive } = fixture(t), destination = path.join(root, "existing");
  fs.mkdirSync(destination);
  assert.throws(() => extractVerified({ tarball: archive, expectedSha256: digest(archive), destination }));
  fs.unlinkSync(path.join(root, "package/scripts/install-agent.ps1"));
  assert.equal(spawnSync("tar", ["-czf", "agent.tgz", "package"], { cwd: root }).status, 0);
  assert.throws(() => extractVerified({ tarball: archive, expectedSha256: digest(archive), destination: path.join(root, "incomplete") }));
});
test("acceptance rejects hard links before extracting an otherwise valid package", t => {
  const { root, archive } = fixture(t);
  fs.linkSync(path.join(root, "package/bin/tokentimer-agent.js"), path.join(root, "package/bin/linked.js"));
  assert.equal(spawnSync("tar", ["-czf", "agent.tgz", "package"], { cwd: root }).status, 0);
  assert.throws(() => extractVerified({ tarball: archive, expectedSha256: digest(archive), destination: path.join(root, "links") }));
  assert.equal(fs.existsSync(path.join(root, "links")), false);
});
