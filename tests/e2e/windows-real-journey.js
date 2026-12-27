"use strict";
/* Installed Windows SYSTEM-agent certificate E2E, invoked by the trusted Windows ACME workflow.
 * Owns the SCM service, protected config, local IIS fixtures and genuine API jobs; public Pebble
 * DNS/CA material and independent TLS prove issuance/renewal. Cleanup preserves only bounded
 * public evidence.
 */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const https = require("node:https");
const http = require("node:http");
const tls = require("node:tls");
const net = require("node:net");
const { spawnSync } = require("node:child_process");
const { installerFailure } = require("./helpers/certops-windows-native-checkpoint");
// The outer API fixture must not erase database ownership after a failed
// native cleanup. Missing/renamed root paths never release this registry.
const unresolvedOwnedRoots = new Set();
function registerOwnedCleanupRoot(root) {
  const original = fs.lstatSync(root, { bigint: true });
  assert.ok(original.isDirectory() && !original.isSymbolicLink());
  assert.equal(fs.realpathSync.native(root), root);
  assert.ok(!unresolvedOwnedRoots.has(root));
  unresolvedOwnedRoots.add(root);
  return () => {
    const current = fs.lstatSync(root, { bigint: true });
    assert.ok(current.isDirectory() && !current.isSymbolicLink() && current.dev === original.dev && current.ino === original.ino, "Preserve changed owned Windows root");
    fs.rmSync(root, { recursive: true, force: false });
    assert.equal(fs.existsSync(root), false);
    unresolvedOwnedRoots.delete(root);
  };
}
function assertAllCleanupSafe() {
  assert.equal(unresolvedOwnedRoots.size, 0, "Preserve database ownership after unresolved Windows native cleanup");
}

function writeOwnedInstallerAdapter(packageRoot, ownedRoot) {
  assert.ok(path.win32.isAbsolute(ownedRoot), "Expected an absolute Windows fixture root");
  const manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, "package.json"), "utf8"));
  assert.ok(!Object.hasOwn(manifest, "windowsBundledRuntime") && !fs.existsSync(path.join(packageRoot, "runtime")),
    "Expected an unbundled Windows qualification package");

  const original = path.join(packageRoot, "scripts/install-agent.ps1");
  const source = fs.readFileSync(original, "utf8").replace(/^\uFEFF/, "");
  const runtimeFlag = [...source.matchAll(/^[ \t]*\$script:RequiresBundledRuntime[ \t]*=[^\r\n]*/gim)];
  assert.equal(runtimeFlag.length, 1, "Unexpected installer runtime selector");
  assert.equal(runtimeFlag[0][0], "$script:RequiresBundledRuntime = $false", "Expected the generic installer runtime");
  const variable = "$LegacyInstallRoot";
  const assignments = /^[ \t]*\$LegacyInstallRoot[ \t]*=[^\r\n]*/gim;
  const matches = [...source.matchAll(assignments)];
  assert.equal(matches.length, 1, "Expected exactly one installer fixture root");
  assert.ok(matches[0][0] === variable + ' = "C:\\ProgramData\\TokenTimerAgent"', "Unexpected installer fixture root");

  const staged = path.join(packageRoot, "scripts/qualification-install.ps1");
  const replacement = variable + " = '" + ownedRoot.replace(/'/g, "''") + "'";
  fs.writeFileSync(staged, "\uFEFF" + source.replace(assignments, () => replacement), { flag: "wx" });
  return staged;
}

function refusedUnreadableSource(stderr) {
  return stderr.split(/\r?\n/).some((line) =>
    line.startsWith("install-agent: ERROR: use a verified package extracted into a protected directory (") &&
    line.includes("OpenRead") && /\\qualification-copy-denied\.txt[^a-zA-Z0-9_.-]/.test(line));
}

function installerFailureCode(stderr) {
  if (typeof stderr !== "string") return "ERR_WINDOWS_INSTALL_FAILED";
  const prefixes = [
    ["use a verified package extracted into a protected directory", "ERR_WINDOWS_INSTALL_SOURCE_PREFLIGHT"],
    ["packaged Node runtime validation failed", "ERR_WINDOWS_INSTALL_RUNTIME_PREFLIGHT"],
    ["installation preflight refused", "ERR_WINDOWS_INSTALL_ROOT_PREFLIGHT"],
    ["native package preflight failed", "ERR_WINDOWS_INSTALL_PACKAGE_PREFLIGHT"],
    ["interrupted upgrade recovery failed", "ERR_WINDOWS_INSTALL_RECOVERY"],
    ["recovery_required: package staging failed", "ERR_WINDOWS_INSTALL_STAGING"],
    ["failed to stage the agent package", "ERR_WINDOWS_INSTALL_STAGING"],
    ["preparation incomplete", "ERR_WINDOWS_INSTALL_PREPARATION"],
    ["upgrade preparation failed", "ERR_WINDOWS_INSTALL_PREPARATION"],
    ["recovery_required: package activation failed", "ERR_WINDOWS_INSTALL_ACTIVATION"],
    ["failed to activate the staged agent package", "ERR_WINDOWS_INSTALL_ACTIVATION"],
    ["recovery_required: upgrade health check failed", "ERR_WINDOWS_INSTALL_HEALTH"],
    ["upgrade failed its health check", "ERR_WINDOWS_INSTALL_HEALTH"],
    ["upgrade failed its post-install health check and was rolled back to the previous version", "ERR_WINDOWS_INSTALL_ROLLED_BACK"],
  ];
  const match = prefixes.find(([prefix]) => stderr.split(/\r?\n/).some(
    (line) => line.startsWith("install-agent: ERROR: " + prefix + " (") ||
      line.startsWith("install-agent: ERROR: " + prefix + ";"),
  ));
  return match ? match[1] : "ERR_WINDOWS_INSTALL_FAILED";
}

function nativeCommandEnvironment(file, additions = {}) {
  const env = { ...process.env, ...additions };
  if (path.basename(file).toLowerCase() === "powershell.exe") for (const name of Object.keys(env)) if (name.toLowerCase() === "psmodulepath") delete env[name];
  return env;
}
function command(program, args) {
  const result = spawnSync(program, args, { encoding: "utf8", timeout: 180000, env: nativeCommandEnvironment(program) });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${program} failed (status ${result.status})`);
  return result.stdout.trim();
}
function ps(script) { return command("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ${script}`]); }
function fixtureSniSelector(domain, port) {
  assert.match(domain, /^certops-(?:adopt-)?[a-f0-9]{12}\.example\.test$/);
  assert.ok(Number.isInteger(port) && port > 0 && port <= 65535);
  return `${domain}:${port}`;
}
function fixtureSniEndpointExists(runPowerShell, domain, port) {
  const endpoint = fixtureSniSelector(domain, port);
  const state = runPowerShell([
    `& netsh.exe http show sslcert hostnameport=${endpoint} | Out-Null`,
    "$status=$LASTEXITCODE",
    "if($status -eq 0){'present';exit 0}",
    "if($status -ne 1){throw 'Cannot query fixture SNI endpoint'}",
    // A scoped failure alone does not establish absence. Require a successful inventory
    // and compare the exact endpoint value without relying on localized netsh labels.
    "$bindings=@(& netsh.exe http show sslcert)",
    "if($LASTEXITCODE -ne 0 -or $bindings.Count -eq 0){throw 'Cannot query HTTP.sys bindings'}",
    `if($bindings -match ('(?:^|[^a-z0-9.-])'+[regex]::Escape('${endpoint}')+'\\s*$')){throw 'Inconsistent fixture SNI endpoint state'}`,
    "'absent';exit 0",
  ].join("; "));
  assert.match(state, /^(present|absent)$/);
  return state === "present";
}
function removeFixtureSniEndpoint(domain, port) {
  const endpoint = fixtureSniSelector(domain, port);
  if (!fixtureSniEndpointExists(ps, domain, port)) return;
  command("netsh.exe", ["http", "delete", "sslcert", `hostnameport=${endpoint}`]);
  assert.equal(fixtureSniEndpointExists(ps, domain, port), false, "Owned SNI endpoint remains");
}
async function waitUntil(check, timeout = 180000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) { const result = await check(); if (result) return result; await new Promise((resolve) => setTimeout(resolve, 500)); }
  throw new Error("Windows real journey timed out");
}
async function fetchPem(endpoint) {
  return new Promise((resolve, reject) => {
    const request = https.get(endpoint, { rejectUnauthorized: false, timeout: 5000 }, (response) => {
      let data = ""; response.on("data", (chunk) => { data += chunk; }); response.on("end", () => response.statusCode === 200 ? resolve(data) : reject(new Error("Pebble CA fetch failed")));
    }); request.on("error", reject); request.on("timeout", () => request.destroy(new Error("CA fetch timeout")));
  });
}

function createDnsProxy(dnsEndpoint) {
  let holdDns = false;
  let heldDnsObserved = false;
  const heldResponses = new Set();
  let dnsProxyRequests = 0;
  const dnsProxy = http.createServer((request, response) => {
    dnsProxyRequests++;
    if (holdDns && request.method === "POST") {
      heldDnsObserved = true; request.resume(); heldResponses.add(response);
      response.once("close", () => heldResponses.delete(response)); return;
    }
    const upstream = http.request(new URL(request.url, dnsEndpoint), { method: request.method, headers: request.headers }, (incoming) => { response.writeHead(incoming.statusCode, incoming.headers); incoming.pipe(response); });
    upstream.on("error", () => { response.statusCode = 502; response.end(); }); request.pipe(upstream);
  });
  return {
    dnsProxy,
    heldResponses,
    requestCount: () => dnsProxyRequests,
    armDns() {
      assert.equal(heldResponses.size, 0);
      heldDnsObserved = false;
      holdDns = true;
    },
    barrierObserved: () => holdDns && heldDnsObserved && heldResponses.size > 0 &&
      [...heldResponses].every((response) => !response.destroyed),
    async releaseDns() {
      holdDns = false;
      const responses = [...heldResponses];
      for (const response of responses) response.destroy();
      await waitUntil(() => responses.every((response) => response.closed) && heldResponses.size === 0, 5000);
    },
  };
}

module.exports = async function qualifyWindows({ pool, baseUrl, workspaceId, userId, createBootstrap, repoRoot, runNamedScenario, checkpoint, historicalSupportingOnly = false }) {
  const stoppedOfflineOnly=process.env.CERTOPS_WINDOWS_STOP_OFFLINE_REQUIRED === "1";
  const aliveGraceOnly=process.env.CERTOPS_WINDOWS_ALIVE_GRACE_REQUIRED === "1";
  const failedRollbackOnly=process.env.CERTOPS_WINDOWS_FAILED_ROLLBACK_REQUIRED === "1";
  const bindFailureOnly=process.env.CERTOPS_WINDOWS_BIND_FAILURE_REQUIRED === "1";
  if(bindFailureOnly){assert.ok(!failedRollbackOnly&&!aliveGraceOnly&&!stoppedOfflineOnly&&!historicalSupportingOnly);assert.equal(process.env.CERTOPS_REPORT_SCOPE,"real-agent-windows-bind-failure/rsa-2048");assert.equal(process.env.CERTOPS_WINDOWS_KEY_PROFILE,"rsa-2048");}
  assert.ok(!failedRollbackOnly||(!aliveGraceOnly&&!stoppedOfflineOnly),"Distinct failed-rollback native scope required");
  if(failedRollbackOnly){assert.equal(process.env.CERTOPS_REPORT_SCOPE,"real-agent-windows-failed-rollback/rsa-2048");assert.equal(process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048","rsa-2048");assert.equal(historicalSupportingOnly,false);assert.ok(!process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE);}
  assert.ok(!(stoppedOfflineOnly&&aliveGraceOnly),"Distinct extended native scopes required");
  if(aliveGraceOnly){assert.equal(process.env.CERTOPS_REPORT_SCOPE,"real-agent-windows-alive-grace/rsa-2048");assert.equal(process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048","rsa-2048");assert.equal(historicalSupportingOnly,false);assert.ok(!process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE);}
  if(stoppedOfflineOnly){assert.equal(process.env.CERTOPS_REPORT_SCOPE,"real-agent-windows-stop-offline/rsa-2048");assert.equal(process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048","rsa-2048");assert.equal(historicalSupportingOnly,false);assert.ok(!process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE);}
  if (historicalSupportingOnly || process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE) {
    assert.equal(process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048", "rsa-2048", "Historical supporting upgrade is limited to RSA2048");
  }
  if (process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE && !historicalSupportingOnly) {
    // Fully drain the historical ASCII-root supporting migration before the
    // mandatory current-candidate Unicode-root journey. Never rewrite old bytes.
    return require("./helpers/certops-windows-installed-paths").runHistoricalThenCurrent(
      (supporting) => qualifyWindows({ pool, baseUrl, workspaceId, userId, createBootstrap, repoRoot, runNamedScenario, checkpoint: supporting ? undefined : checkpoint, historicalSupportingOnly: supporting }),
    );
  }
  const keyProfiles = { "rsa-2048": { keyAlgorithm: "rsa", keySize: 2048 }, "rsa-3072": { keyAlgorithm: "rsa", keySize: 3072 }, "rsa-4096": { keyAlgorithm: "rsa", keySize: 4096 }, "ec-p256": { keyAlgorithm: "ecdsa", keySize: 256 }, "ec-p384": { keyAlgorithm: "ecdsa", keySize: 384 } };
  const keyProfile = keyProfiles[process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"];
  assert.ok(keyProfile, "unknown Windows qualification key profile");
  const privateKeyGetter = keyProfile.keyAlgorithm === "rsa" ? "[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)" : "[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($c)";
  assert.equal(process.platform, "win32");
  assert.equal(process.arch, "x64", "current full installed-agent matrix qualifies native amd64 execution");
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1");
  assert.ok(process.env.RUNNER_TEMP && fs.statSync(process.env.RUNNER_TEMP).isDirectory());
  assert.equal(ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"), "S-1-5-18", "installed-agent qualification harness must run as SYSTEM to observe restricted agent state");
  assert.equal(ps("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"), "True");
  assert.notEqual(spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status, 0, "refuse to replace an existing agent service");
  const caEndpoint = new URL(process.env.CERTOPS_PEBBLE_DIRECTORY);
  const dnsEndpoint = new URL(process.env.CERTOPS_PEBBLE_DNS_API);
  assert.equal(caEndpoint.protocol, "https:"); assert.equal(dnsEndpoint.protocol, "http:");
  for (const endpoint of [caEndpoint, dnsEndpoint]) assert.ok(["localhost", "127.0.0.1"].includes(endpoint.hostname));
  const installedPaths = require("./helpers/certops-windows-installed-paths");
  const { plaintextToken } = await createBootstrap();
  const bundledPackage = require("./helpers/certops-windows-bundled-package");
  const bundled = bundledPackage.selectedPackage() === "bundled" ? await bundledPackage.installBundledPackage({
    ps, command, repoRoot, baseUrl, workspaceId, bootstrapToken: plaintextToken, waitUntil, checkpoint,
    registerOwnedRoot: registerOwnedCleanupRoot, commandEnvironment: nativeCommandEnvironment, installerFailureCode,
  }) : null;
  const bundledFactsPath = path.join(repoRoot, "qualification-results", bundledPackage.FACTS_NAME);
  assert.equal(fs.existsSync(bundledFactsPath), false, "Refuse stale bundled package facts");
  const passedScenarios = [];
  if (bundled) {
    const run = runNamedScenario;
    runNamedScenario = async (name, work) => { const result = await run(name, work); passedScenarios.push(name); return result; };
  }
  const installedPathReceipt = bundled ? bundled.receipt : installedPaths.createProtectedOwnedRoot(
    ps, path.join(repoRoot, "packages/agent/scripts/install-agent.ps1"), historicalSupportingOnly,
  );
  const workDir = installedPathReceipt.root;
  const removeOwnedRootAfterNativeCleanup = registerOwnedCleanupRoot(workDir);
  const stoppedOffline=stoppedOfflineOnly?require("./helpers/certops-windows-stop-offline"):null;
  const ownedStopObservers=[];let stoppedOfflineResult;
  const aliveGrace=aliveGraceOnly?require("./helpers/certops-windows-alive-grace"):null;
  const aliveCommand=aliveGraceOnly?require("./helpers/certops-windows-alive-grace-command"):null,ownedAliveCommands=[];let commandBarrier,resultGateway,aliveGraceResult;
  const aliveGraceFactsPath=path.join(repoRoot,"qualification-results","windows-alive-grace-native-facts.json");
  if(aliveGraceOnly)assert.equal(fs.existsSync(aliveGraceFactsPath),false,"Refuse stale alive-grace native facts");
  const stoppedOfflineFactsPath=path.join(repoRoot,"qualification-results","windows-stop-offline-native-facts.json");
  if(stoppedOfflineOnly)assert.equal(fs.existsSync(stoppedOfflineFactsPath),false,"Refuse stale stopped/offline nativefacts");
  let installedPathProof;
  const serviceControls = require("./helpers/certops-windows-service-controls");
  const activeServiceControls=require("./helpers/certops-windows-active-service-controls");
  const multiTargetAdmission=require("./helpers/certops-windows-multi-target-admission-refusal");
  const verifyRollback=require("./helpers/certops-windows-installed-verify-rollback");
  const ownedVerifyRollback=[];let verifyRollbackProof;
  const bindFailure=bindFailureOnly?require("./helpers/certops-windows-installed-bind-failure-native"):null;let bindFailureResult;
  const bindFailureFactsPath=path.join(repoRoot,"qualification-results","windows-bind-failure-native-facts.json");
  if(bindFailureOnly)assert.equal(fs.existsSync(bindFailureFactsPath),false,"Refuse stale native bind-failure facts");
  const failedRollback=failedRollbackOnly?require("./helpers/certops-windows-installed-failed-rollback"):null;let failedRollbackResult;
  const failedRollbackFactsPath=path.join(repoRoot,"qualification-results","windows-failed-rollback-native-facts.json");
  if(failedRollbackOnly)assert.equal(fs.existsSync(failedRollbackFactsPath),false,"Refuse stale failed-rollback nativefacts");
  const verifyRollbackProofPath=path.join(repoRoot,"qualification-results",`windows-installed-verify-rollback-${process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048"}.json`);
  assert.equal(fs.existsSync(verifyRollbackProofPath),false,"Refuse stale installed verification rollback proof");
  let multiTargetAdmissionProof;
  const multiTargetAdmissionProofPath=path.join(repoRoot,"qualification-results",`windows-multi-target-admission-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(multiTargetAdmissionProofPath),false,"Refuse stale public multi-target admission proof");
  let activeServiceControlProof;
  const activeServiceProofPath=path.join(repoRoot,"qualification-results",`windows-active-service-controls-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(activeServiceProofPath),false,"Refuse stale active-phase SCM proof");
  const configEncoding = require("./helpers/certops-windows-config-encoding");
  const publicRetirement = require("./helpers/certops-windows-public-retirement");
  let publicRetirementProof;
  const publicRetirementProofPath=path.join(repoRoot,"qualification-results",`windows-public-retirement-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(publicRetirementProofPath),false,"Refuse stale public retirement proof");
  let configEncodingProof;
  const credentialRefusal=require("./helpers/certops-windows-credential-refusal");
  const signingPinRefusal=require("./helpers/certops-windows-signing-pin-refusal");
  let signingPinRefusalProof;
  const signingPinRefusalProofPath=path.join(repoRoot,"qualification-results",`windows-signing-pin-refusal-${process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048"}.json`);
  assert.equal(fs.existsSync(signingPinRefusalProofPath),false,"Refuse stale signing-pin startup proof");
  const sourceJunction=require("./helpers/certops-windows-source-junction");let sourceJunctionProof;
  const sourceJunctionProofPath=path.join(repoRoot,"qualification-results",`windows-source-junction-${process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048"}.json`);
  assert.equal(fs.existsSync(sourceJunctionProofPath),false,"Refuse stale source junction proof");
  const weakAcl=require("./helpers/certops-windows-installed-weak-acl");let weakAclProof;
  const weakAclProofPath=path.join(repoRoot,"qualification-results",`windows-installed-weak-acl-${process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048"}.json`);
  assert.equal(fs.existsSync(weakAclProofPath),false,"Refuse stale installed weak ACL proof");
  let credentialRefusalProof;
  const credentialRefusalProofPath=path.join(repoRoot,"qualification-results",`windows-credential-refusal-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(credentialRefusalProofPath),false,"Refuse stale installed credential refusal proof");
  const retentionConfig=require("./helpers/certops-windows-retention-config");
  let retentionConfigProof;
  const retentionConfigProofPath=path.join(repoRoot,"qualification-results",`windows-retention-config-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(retentionConfigProofPath),false,"Refuse stale retention policy configuration proof");
  const configEncodingProofPath=path.join(repoRoot,"qualification-results",`windows-config-encoding-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(configEncodingProofPath),false,"Refuse stale installed encoding proof");
  let serviceControlProof;
  const serviceControlProofPath=path.join(repoRoot,"qualification-results",`windows-service-controls-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(serviceControlProofPath),false,"Refuse stale installed SCM control proof");
  const installedPathProofPath=path.join(repoRoot,"qualification-results",`windows-installed-paths-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(installedPathProofPath),false,"Refuse stale Unicode installed-path proof");
  const configDir = path.join(workDir, "state"); if (!bundled) fs.mkdirSync(configDir);
  let outputPrivacy, keyReuseRefusalProof, installedIisRefusalProof, installedCrashProof;
  let acmeRoot, removeOwnedAcmeRoot;
  const ownedIisRefusalShadows=[];
  const crashProofPath=path.join(repoRoot,"qualification-results",`windows-native-crash-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);assert.equal(fs.existsSync(crashProofPath),false,"Refuse stale installed crash proof");
  const installedIisRefusalProofPath=path.join(repoRoot,"qualification-results",`windows-installed-iis-refusal-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);assert.equal(fs.existsSync(installedIisRefusalProofPath),false,"Refuse stale installed IIS refusal proof");
  const reuseProofPath=path.join(repoRoot,"qualification-results",`windows-key-reuse-refusal-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);assert.equal(fs.existsSync(reuseProofPath),false,"Refuse stale Windows reuse refusal proof");
  let publicSession, publicIssuanceFacts, publicIssueInput;
  const ownedHandoffs=[];let installedHandoffProof;
  const handoffProofPath=path.join(repoRoot,"qualification-results",`windows-installed-handoff-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);assert.equal(fs.existsSync(handoffProofPath),false,"Refuse stale installed service handoff proof");
  const publicIssueProofPath=path.join(repoRoot,"qualification-results",`windows-public-issue-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`);
  assert.equal(fs.existsSync(publicIssueProofPath),false,"Refuse stale public admission proof");
  const domain = `certops-${crypto.randomBytes(6).toString("hex")}.example.test`;
  const storeState = {};
  const storeDomain = `certops-store-${crypto.randomBytes(6).toString("hex")}.example.test`;
  const storeQualification = require("./helpers/certops-windows-renewal-groups");
  const adoptionDomain = `certops-adopt-${crypto.randomBytes(6).toString("hex")}.example.test`;
  const site = `CertOps-${crypto.randomUUID()}`;
  const agentId = bundled ? bundled.agentId : `windows-${crypto.randomUUID()}`;
  const socket = net.createServer(); await new Promise((resolve, reject) => { socket.once("error", reject); socket.listen(0, "127.0.0.1", resolve); });
  const port = socket.address().port; await new Promise((resolve) => socket.close(resolve));
  const roots = [];
  const ownedJobs = [];
  let serviceOwned = Boolean(bundled);
  let siteOwned = false;
  let certificateId, deployImport;
  const dryRun = require("./helpers/certops-windows-certificate-dry-run");
  let deployedThumbprint;
  let journeyFailure;
  let werSnapshot;
  const readWerPolicy = () => JSON.parse(ps("$p='HKLM:\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps\\node.exe'; $exists=Test-Path $p; $v=$null; $kind=$null; if ($exists) { $k=Get-Item $p; if ($k.GetValueNames() -contains 'DumpType') { $v=$k.GetValue('DumpType',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $kind=[string]$k.GetValueKind('DumpType') } }; [pscustomobject]@{exists=$exists;value=$v;kind=$kind} | ConvertTo-Json -Compress"));
  let installerFixture;
  let candidateRoot;
  const errors = [];
  const { dnsProxy, heldResponses, requestCount, armDns, barrierObserved, releaseDns } = createDnsProxy(dnsEndpoint);
  await new Promise((resolve, reject) => { dnsProxy.once("error", reject); dnsProxy.listen(0, "127.0.0.1", resolve); });
  const cleanup = async (action) => { try { await action(); } catch (error) { errors.push(error); } };
  try {
    if (bundled) {
      // The installer already registered the agent. Stop it before the operator
      // configuration is written, as documented for this package.
      await assertBootstrapEnvironmentScrubbed({ pool, workspaceId, agentId, configDir });
      command("sc.exe", ["stop", "TokenTimerAgent"]);
      await waitUntil(() => /STOPPED/.test(command("sc.exe", ["query", "TokenTimerAgent"])), 30000);
    }
    const management = "https://127.0.0.1:15000";
    for (const [endpoint, store] of [["roots/0", "Root"], ["intermediates/0", "CA"]]) {
      const pem = await fetchPem(`${management}/${endpoint}`);
      const thumbprint = new crypto.X509Certificate(pem).fingerprint.replace(/:/g, "");
      assert.equal(ps(`[bool](Test-Path 'Cert:\\LocalMachine\\${store}\\${thumbprint}')`), "False", "refuse ownership of pre-existing CA trust");
      roots.push({ store, thumbprint, pem });
      const file = path.join(workDir, `${store}.pem`); fs.writeFileSync(file, pem);
      command("certutil.exe", ["-addstore", store, file]);
    }
    const credentialsFile = path.join(configDir, "dns.json");
    fs.writeFileSync(credentialsFile, JSON.stringify({ baseUrl: `http://127.0.0.1:${dnsProxy.address().port}`, allowInsecureLocalHttp: true }));
    const bash = process.env.CERTOPS_WINDOWS_BASH;
    const acmeSh = process.env.CERTOPS_WINDOWS_ACMESH;
    assert.ok(bash && acmeSh && fs.existsSync(bash) && fs.existsSync(acmeSh));
    // Leave headroom below the shared machine-route limiter for discovery, logs and results.
    const nativeAcmeArgs=[acmeSh,"--insecure","--accountemail","certops@example.test"];
    if(aliveGraceOnly)commandBarrier=aliveCommand.createCommandBarrier({root:workDir,program:bash,args:nativeAcmeArgs,ownedResources:ownedAliveCommands});
    acmeRoot=installedPaths.createProtectedOwnedRoot(ps,path.join(repoRoot,"packages/agent/scripts/install-agent.ps1"),false,{acmeScratch:true});
    removeOwnedAcmeRoot=registerOwnedCleanupRoot(acmeRoot.root);
    outputPrivacy=await require("./helpers/certops-windows-output-privacy").prepareOutputPrivacy(workDir,commandBarrier?commandBarrier.argv[0]:bash,commandBarrier?commandBarrier.argv.slice(1):nativeAcmeArgs,baseUrl,{acmeRoot:acmeRoot.root});
    if(aliveGraceOnly)resultGateway=await require("./helpers/certops-acme-result-outage").startResultOutageGateway({upstreamUrl:outputPrivacy.agentUrl});
    const installedConfig = bundled ? JSON.parse(fs.readFileSync(path.join(configDir, "config.json"), "utf8")) : {};
    fs.writeFileSync(path.join(configDir, "config.json"), JSON.stringify({ ...installedConfig, serverUrl: resultGateway?resultGateway.agentUrl:outputPrivacy.agentUrl, agentId, allowInsecureLocalHttp: true, ...(aliveGraceOnly?{}:{pollIntervalMs:2000}), heartbeatIntervalMs: 5000, windowsDiscovery: { enabled: !aliveGraceOnly, intervalMs: 5000, stores: ["My"] }, declaredTargetSelectors: [domain, adoptionDomain, storeDomain], declaredCommandProfileNames: ["qualification-acmesh"], execution: { enabled: true, dryRun: false }, policy: { allowedPaths: [workDir], allowedCommands: { "qualification-acmesh": { argv: outputPrivacy.argv } }, allowedCaEndpoints: [caEndpoint.href], allowedDnsZones: ["example.test"], allowedDnsProviders: ["pebble-challtestsrv"] }, dnsProviders: { "pebble-challtestsrv": { credentialsFile }, zoneProviderMap: { "example.test": "pebble-challtestsrv" } }, dnsPropagation: { resolvers: [process.env.CERTOPS_PEBBLE_DNS_RESOLVER], checkAuthoritative: false, intervalMs: 500, timeoutMs: 30000 } }));
    const platform = require(path.join(repoRoot, "packages/agent/src/platform"));
    // The installer with bundled Node.js already set the permissions of its files.
    if (!bundled) platform.applyRestrictivePermissions(configDir, { kind: "directory" });
    if (!bundled) platform.applyRestrictivePermissions(path.join(configDir, "config.json"), { kind: "file" });
    platform.applyRestrictivePermissions(credentialsFile, { kind: "file" });
    siteOwned = true;
    ps(`Import-Module WebAdministration; New-Website -Name '${site}' -PhysicalPath '${workDir.replace(/'/g, "''")}' -IPAddress '*' -Port ${port} -HostHeader '${domain}' -Ssl | Out-Null; Set-WebBinding -Name '${site}' -BindingInformation '*:${port}:${domain}' -PropertyName sslFlags -Value 1`);
    // Run the exact freshly packed candidate bytes, rather than resolving
    // runtime modules from the checkout. The source packer has no signing
    // authority; this proves candidate completeness, not release provenance.
    let checkedArchiveDigest;
    if (bundled) {
      candidateRoot = bundled.candidateRoot;
      checkedArchiveDigest = bundled.package.sha256;
    } else {
      checkpoint?.advance("candidate-pack");
      const packaged = require(path.join(repoRoot, "packages/agent/scripts/pack-release")).main(["--out-dir", path.join(workDir, "release-package")]);
      checkedArchiveDigest = require(path.join(repoRoot, "packages/agent/scripts/host/package-fixture")).verifyArchiveDigest(packaged.tarballPath, packaged.checksumPath);
      const packageDirectory = path.join(workDir, "candidate-package");
      fs.mkdirSync(packageDirectory);
      command("tar.exe", ["-xzf", packaged.tarballPath, "-C", packageDirectory]);
      candidateRoot = path.join(packageDirectory, "package");
    }
    const candidateVersion = JSON.parse(fs.readFileSync(path.join(candidateRoot, "package.json"))).version;
    assert.equal(candidateVersion, JSON.parse(fs.readFileSync(path.join(repoRoot, "packages/agent/package.json"))).version);
    const host = path.join(candidateRoot, "bin", "tokentimer-agent-host-amd64.exe");
    require(path.join(repoRoot, "packages/agent/scripts/host/package-fixture")).verifyPeArchitecture(host, 0x8664);
    const publicPackageEvidence = { version: candidateVersion, windowsPackage: bundled ? "bundled" : "generic", archiveSha256: checkedArchiveDigest, unsignedCandidate: true,
      installerAdapter: bundled ? "none" : "temporary-owned-root", nativeExecutionArchitecture: process.arch, helperDigests: {} };
    for (const arch of bundled ? ["amd64"] : ["amd64", "arm64"]) {
      const name = `tokentimer-agent-host-${arch}.exe`;
      publicPackageEvidence.helperDigests[name] = crypto.createHash("sha256").update(fs.readFileSync(path.join(candidateRoot, "bin", name))).digest("hex");
    }
    const reportDirectory = path.join(repoRoot, "qualification-results", ...(historicalSupportingOnly ? ["historical-supporting-rsa-2048"] : []));
    if (historicalSupportingOnly) { assert.equal(fs.existsSync(reportDirectory), false, "Refuse prior historical supporting output directory"); fs.mkdirSync(reportDirectory, { recursive: false }); }
    else fs.mkdirSync(reportDirectory, { recursive: true });
    fs.writeFileSync(path.join(reportDirectory, `windows-candidate-${process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048"}.json`), JSON.stringify(publicPackageEvidence));
    installerFixture = bundled ? bundled.installer : writeOwnedInstallerAdapter(candidateRoot, workDir);
    let initialInstaller = installerFixture;
    let initialHost = host;
    let historicalEvidence;
    if (process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE) {
      const historicalPackage = path.resolve(process.env.CERTOPS_WINDOWS_HISTORICAL_PACKAGE);
      const runnerRoot = path.resolve(process.env.RUNNER_TEMP);
      const relative = path.relative(runnerRoot, historicalPackage);
      assert.ok(relative && !relative.startsWith("..") && !path.isAbsolute(relative), "historical fixture package must be inside runner temporary directory");
      historicalEvidence = JSON.parse(fs.readFileSync(path.join(historicalPackage, "historical-source-build.json")));
      const historical = require(path.join(repoRoot, "scripts/certops-historical-windows-package")).historical;
      assert.equal(historicalEvidence.provenance, "historical-source-build");
      assert.equal(historicalEvidence.commit, historical.commit);
      assert.equal(historicalEvidence.tagObject, historical.tagObject);
      assert.equal(historicalEvidence.version, historical.version);
      assert.equal(historicalEvidence.publishedArchiveUsedForInstallation, false);
      assert.notEqual(candidateVersion, historical.version, "historical lane requires genuine distinct package versions");
      const historicalArchive = path.join(historicalPackage, `tokentimer-agent-${historical.version}.tgz`);
      assert.equal(require(path.join(repoRoot, "packages/agent/scripts/host/package-fixture")).verifyArchiveDigest(historicalArchive, `${historicalArchive}.sha256`), historicalEvidence.archiveSha256);
      const historicalExtract = path.join(workDir, "historical-package"); fs.mkdirSync(historicalExtract);
      command("tar.exe", ["-xzf", historicalArchive, "-C", historicalExtract]);
      const historicalRoot = path.join(historicalExtract, "package");
      assert.equal(JSON.parse(fs.readFileSync(path.join(historicalRoot, "package.json"))).version, historical.version);
      for (const arch of ["amd64", "arm64"]) {
        const helper = path.join(historicalRoot, "bin", `tokentimer-agent-host-${arch}.exe`);
        require(path.join(repoRoot, "packages/agent/scripts/host/package-fixture")).verifyPeArchitecture(helper, arch === "amd64" ? 0x8664 : 0xaa64);
        assert.equal(crypto.createHash("sha256").update(fs.readFileSync(helper)).digest("hex"), historicalEvidence.helpers[arch]);
      }
      initialInstaller = writeOwnedInstallerAdapter(historicalRoot, workDir);
      initialHost = path.join(historicalRoot, "bin/tokentimer-agent-host-amd64.exe");
    }
    werSnapshot = readWerPolicy();
    // Both installers preserve Windows Error Reporting policy. Record the
    // baseline before invoking either installer and never rewrite its value.
    fs.writeFileSync(path.join(workDir, "installer-ownership.json"), JSON.stringify({ service: "TokenTimerAgent", root: workDir, wer: werSnapshot }));
    serviceOwned = true;
    if (bundled) {
      command("sc.exe", ["start", "TokenTimerAgent"]);
      await waitUntil(() => /RUNNING/.test(command("sc.exe", ["query", "TokenTimerAgent"])), 30000);
    } else {
      checkpoint?.advance("scm-install");
      const installStart = performance.now();
      const installed = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", initialInstaller,
        "--api-url", baseUrl, "--workspace-id", String(workspaceId), "--allow-insecure-local-http", "--no-trust-store"],
      { encoding: "utf8", timeout: 180000, env: nativeCommandEnvironment("powershell.exe", { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: plaintextToken }) });
      if (installed.status !== 0) {
        throw installerFailure("Checked product installer failed on the owned root", installed, performance.now() - installStart, installerFailureCode);
      }
      checkpoint?.advance("scm-activation");
    }
    assert.deepEqual(readWerPolicy(), werSnapshot, "The installer must preserve existing WER policy");
    if (process.env.CERTOPS_WER_EXPERIMENTAL_PROBE === "1") {
      const probe = await require(path.join(repoRoot, "packages/agent/scripts/host/wer-abort-probe")).probeWerCustomDump({ workDir, powershell: ps });
      console.log(JSON.stringify({ werDiagnostic: probe }));
    }
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe"))).digest("hex"),
      crypto.createHash("sha256").update(fs.readFileSync(initialHost)).digest("hex"), "product installer must activate the checked native helper bytes");
    if (!bundled) checkpoint?.advance("enrollment");
    await waitUntil(async () => (await pool.query("SELECT 1 FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 AND retired_at IS NULL", [workspaceId, agentId])).rows.length);
    checkpoint?.advance("scm-identity");
    const identity = JSON.parse(ps("$s=Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\"; $p=Get-CimInstance Win32_Process -Filter \"ProcessId=$($s.ProcessId)\"; $owner=Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid; [pscustomobject]@{state=$s.State; ownerSid=$owner.Sid} | ConvertTo-Json -Compress"));
    assert.equal(identity.state, "Running");
    assert.equal(identity.ownerSid, "S-1-5-18", "real service host must execute as LocalSystem");
    checkpoint?.advance("bootstrap-scrub");
    // Enrollment alone does not prove the agent has finished local registration.
    await assertBootstrapEnvironmentScrubbed({ pool, workspaceId, agentId, configDir });
    if (historicalEvidence) {
      await waitUntil(async () => (await pool.query("SELECT 1 FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 AND agent_version=$3 AND last_seen_at IS NOT NULL", [workspaceId, agentId, historicalEvidence.version])).rows.length);
      await require("./helpers/certops-windows-source-upgrade").qualifySourceUpgrade({ workDir, repoRoot, ps, waitUntil, reportDirectory, historicalEvidence, candidateVersion, migrate: async () => {
      const historyJob=await require(path.join(repoRoot,"apps/api/services/certops/jobs")).createCertificateJob({client:pool,workspaceId,operation:"noop",source:"api",mode:"dry_run",requestedByUserId:userId});
      ownedJobs.push(historyJob.id);
      const historySql="SELECT id,status,operation,mode,completed_at,claimed_by_agent_id,result_metadata FROM certificate_jobs WHERE workspace_id=$1 AND id=$2";
      const {historicalDryRunNoop}=require("./helpers/certops-windows-source-upgrade");
      let historicalJob;
      try { historicalJob=await waitUntil(async()=>historicalDryRunNoop((await pool.query(historySql,[workspaceId,historyJob.id])).rows[0],historyJob.id)); }
      catch(error){if(error?.message==="Windows real journey timed out")throw new Error("Historical dry-run noop completion timed out");throw error;}
      assert.equal((await pool.query("SELECT 1 FROM certops_agents WHERE id=$1 AND workspace_id=$2 AND agent_id=$3",[historicalJob.claimed_by_agent_id,workspaceId,agentId])).rows.length,1,"Historical scheduled job must belong to this actual registered service agent");
      await waitUntil(() => fs.existsSync(path.join(configDir,"signing-key-pin.json")));
      const migrationWerPolicy=readWerPolicy();
      const historicalCredential = fs.readFileSync(path.join(configDir, "credential"));
      const historicalConfig = fs.readFileSync(path.join(configDir, "config.json"));
      const historicalPin = fs.readFileSync(path.join(configDir, "signing-key-pin.json"));
      const historicalSeen = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0].last_seen_at;
      const migratedBootstrap = await createBootstrap();
      const migrationStart = performance.now();
      const migrated = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installerFixture,
        "--api-url", baseUrl, "--workspace-id", String(workspaceId), "--allow-insecure-local-http", "--no-trust-store"],
      { encoding: "utf8", timeout: 180000, env: nativeCommandEnvironment("powershell.exe", { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: migratedBootstrap.plaintextToken }) });
      if (migrated.error || migrated.status !== 0) {
        throw installerFailure("Distinct historical-source version upgrade failed", migrated, performance.now() - migrationStart, installerFailureCode);
      }
      assert.deepEqual(readWerPolicy(),migrationWerPolicy,"Candidate upgrade must preserve existing legacy WER policy without claiming dump suppression");
      assert.deepEqual(fs.readFileSync(path.join(configDir, "credential")), historicalCredential);
      assert.deepEqual(fs.readFileSync(path.join(configDir, "config.json")), historicalConfig);
      assert.deepEqual(fs.readFileSync(path.join(configDir, "signing-key-pin.json")), historicalPin, "upgrade must preserve the actual operational signing-key pin");
      assert.deepEqual(fs.readFileSync(path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe")), fs.readFileSync(host));
      await waitUntil(async () => (await pool.query("SELECT 1 FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 AND agent_version=$3 AND last_seen_at>$4", [workspaceId, agentId, candidateVersion, historicalSeen])).rows.length);
      assert.deepEqual((await pool.query(historySql,[workspaceId,historyJob.id])).rows[0],historicalJob,"Upgrade must preserve actual previously completed scheduler history");
      return { werPolicyPreserved:true,schedulerHistoryPreserved:true, distinctVersionObserved:true, credentialPreserved:true, configurationPreserved:true, signingKeyPinPreserved:true, sameAgentIdentity:true, authenticatedCandidateHeartbeat:true, candidateHelperActivated:true };
      } });
    }
    if (historicalSupportingOnly) { assert.ok(historicalEvidence, "Historical subrun requires verified historical bytes"); return; }
    checkpoint?.advance("adoption");
    if(!aliveGraceOnly&&!failedRollbackOnly)await require("./windows-adoption-retention-journey")({ pool, baseUrl, workspaceId, agentId, configDir, workDir, repoRoot, dnsRequestCount: requestCount, wrapperReceipts: { directory: outputPrivacy.directory, runId: outputPrivacy.recipe.runId }, domain: adoptionDomain, keyProfile, caEndpoint: caEndpoint.href, caRoots: roots.map(root => root.pem), ps, command, assertSniEndpointAbsent: (host, port) => assert.equal(fixtureSniEndpointExists(ps, host, port), false, "Foreign SNI endpoint"), removeFixtureSniEndpoint });
    checkpoint?.advance("journey");
    publicSession = await require("./helpers/certops-api-fixture").createApiFixture(baseUrl);
    const publicAdmission = require("./helpers/certops-windows-public-issuance");
    const input = publicIssueInput = publicAdmission.buildPublicWindowsIssue({ workspaceId, keyProfile, domain, site, port, caEndpoint: caEndpoint.href });
    const admitted = await publicAdmission.admitPublicWindowsIssue({ baseUrl, pool, workspaceId, session: publicSession, input, ownedJobs });
    publicIssuanceFacts = admitted.facts;
    const job = admitted.job; certificateId = job.subjectId;
    assert.ok(job.id && certificateId);
    await waitUntil(async () => { const row = (await pool.query("SELECT status FROM certificate_jobs WHERE id=$1", [job.id])).rows[0]; if (["failed", "rejected", "cancelled"].includes(row?.status)) throw new Error(`Windows real job terminated ${row.status}`); return row?.status === "succeeded"; });
    const observed = await new Promise((resolve, reject) => { const connection = tls.connect({ host: "127.0.0.1", port, servername: domain, ca: roots.map((root) => root.pem), rejectUnauthorized: true }, () => { resolve(connection.getPeerCertificate()); connection.end(); }); connection.once("error", reject); connection.setTimeout(10000, () => connection.destroy(new Error("Independent IIS TLS timeout"))); });
    const thumbprint = observed.fingerprint.replace(/:/g, "");
    deployedThumbprint = thumbprint;
    assert.equal(new crypto.X509Certificate(observed.raw).checkHost(domain), domain);
    assert.equal(ps(`$c=Get-Item 'Cert:\\LocalMachine\\My\\${thumbprint}'; [bool]$c.HasPrivateKey`), "True");
    assert.equal(ps(`$c=Get-Item 'Cert:\\LocalMachine\\My\\${thumbprint}'; $k=$null; try { $k=${privateKeyGetter}; [string]$k.Key.ExportPolicy } finally { if ($k) { $k.Dispose() }; $c.Dispose() }`), "None", "issued CNG key must remain non-exportable");
    assert.equal(Number(ps(`$c=Get-Item 'Cert:\\LocalMachine\\My\\${thumbprint}'; $k=$null; try { $k=${privateKeyGetter}; $k.KeySize } finally { if ($k) { $k.Dispose() }; $c.Dispose() }`)), keyProfile.keySize);
    assert.ok(command("netsh.exe", ["http", "show", "sslcert", `hostnameport=${domain}:${port}`]).toLowerCase().includes(thumbprint.toLowerCase()));
    assert.ok((await pool.query("SELECT 1 FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2", [workspaceId, job.id])).rows.length, "agent result evidence must persist");
    publicIssuanceFacts.nativeJobSucceeded = true;
    publicIssuanceFacts.nativeCngIisTrustedTlsVerified = true;
    installedPathProof = await runNamedScenario(bundled ? installedPaths.bundledScenarioName : installedPaths.scenarioName, () => installedPaths.qualifyInstalledPaths({ receipt: installedPathReceipt, configDir, candidateRoot, ps, pool, workspaceId, jobId: job.id, agentId, publicIssuanceFacts }));
    if(bindFailureOnly){
      bindFailureResult=await runNamedScenario(bindFailure.SCENARIO,()=>bindFailure.qualify({receipt:installedPathReceipt,configDir,ps,run:command,pool,workspaceId,certificateId,agentId,publicSession,ownedJobs,ownedShadows:ownedVerifyRollback,waitUntil,thumbprint,domain,site,port,roots}));
      deployedThumbprint=bindFailureResult.latestThumbprint;return;
    }
    if(failedRollbackOnly){
      failedRollbackResult=await runNamedScenario(failedRollback.SCENARIO,()=>failedRollback.qualify({receipt:installedPathReceipt,configDir,ps,run:command,pool,workspaceId,certificateId,agentId,publicSession,ownedJobs,ownedShadows:ownedVerifyRollback,waitUntil,thumbprint,domain,site,port,roots}));
      deployedThumbprint=failedRollbackResult.latestThumbprint;return;
    }
    if(aliveGraceOnly){
      const managed=(await pool.query("SELECT cp.public_metadata FROM managed_certificates mc JOIN certificate_profiles cp ON cp.workspace_id=mc.workspace_id AND cp.id=mc.profile_id WHERE mc.workspace_id=$1 AND mc.id=$2",[workspaceId,certificateId])).rows;assert.equal(managed.length,1);const profile=managed[0].public_metadata.renewalProfile;
      aliveGraceResult=await runNamedScenario(require("./helpers/certops-windows-alive-grace-proof").SCENARIO,()=>aliveGrace.qualifyAliveGrace({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,certificateId,agentId,profile,publicSession,ownedJobs,ownedShadows:ownedVerifyRollback,ownedObservers:ownedStopObservers,powershell:path.join(process.env.SystemRoot,"System32/WindowsPowerShell/v1.0/powershell.exe"),run:command,waitUntil,commandBarrier,resultGateway,outputPrivacy,thumbprint,domain,site,port,roots}));
      deployedThumbprint=aliveGraceResult.latestThumbprint;return;
    }
    const credentialFile = path.join(configDir, "credential");
    for (const protectedPath of [configDir, credentialFile]) {
      assert.equal(ps(`$a=Get-Acl -LiteralPath '${protectedPath.replace(/'/g, "''")}'; if (!$a.AreAccessRulesProtected) { throw 'Inherited service state ACL' }; foreach ($r in $a.Access) { if ($r.AccessControlType -eq 'Allow') { $sid=$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; if ($sid -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Unexpected service state trustee' } } }; 'restricted'`),
        "restricted", "independent native state/credential ACL must allow only SYSTEM and Administrators");
    }
    const credentialDigest = crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex");
    serviceControlProof = await runNamedScenario(serviceControls.SCENARIO, () => serviceControls.qualifyServiceControls({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,agentId,thumbprint,domain,port,roots}));
    let lastSeenBeforeRestart = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0].last_seen_at;
    // The package with bundled Node.js never runs over an installed agent.
    if (!bundled) {
      if ((process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048") === "rsa-2048") {
        // This supporting check executes only the AST-extracted production swap
        // function against owned temporary files, then the full fixture below
        // independently observes the actual installed service and trusted TLS.
        checkpoint?.journeyStep("installer-swap");
        const swapProof = JSON.parse(command("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path.join(repoRoot,"scripts/certops-installer-swap.test.ps1")]));
        for (const field of ["productionAstParsed","bothRenamesProtected","unexpectedPathsRefused","realFirstRenameRefused","predecessorPreserved","failedStagingRemoved","handleReleased","actualPositiveActivation","existingRecoveryPreserved","actualSecondRenameRestoration"]) assert.equal(swapProof[field],true,field);
        assert.equal(swapProof.scope,"owned-temporary-filesystem-only");

        checkpoint?.journeyStep("installer-pe");
        const peProof=JSON.parse(command("powershell.exe",["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",path.join(repoRoot,"scripts/certops-installer-pe.test.ps1")]));
        assert.equal(peProof.scope,"supporting-production-pe-preactivation-not-installer-service-execution");assert.equal(peProof.positiveRealCompiledImages,4);assert.equal(peProof.refusedCases.length,48);assert.equal(peProof.productionSourceAndStageHooks,true);assert.equal(peProof.replacementStagePreserved,true);
        checkpoint?.journeyStep("first-rename");
        await require("./helpers/certops-windows-rename-refusal").qualifyRenameRefusal({pool,workspaceId,agentId,configDir,workDir,repoRoot,installerFixture,createBootstrap,baseUrl,domain,port,roots,thumbprint,powershell:ps,run:command,waitUntil});
        checkpoint?.journeyStep("second-rename");
        await require("./helpers/certops-windows-second-rename").qualifySecondRename({receipt:installedPathReceipt,pool,workspaceId,agentId,configDir,workDir,repoRoot,packageDir:candidateRoot,installerFixture,domain,port,roots,thumbprint,powershell:ps,run:command,waitUntil});
      }
      checkpoint?.journeyStep("installer-upgrade");
      const preUpgradeConfig = fs.readFileSync(path.join(configDir, "config.json"));
      const preUpgradeServicePid = ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId");
      const upgradeBootstrap = await createBootstrap();
      const upgradeStart = performance.now();
      const upgrade = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installerFixture,
        "--api-url", baseUrl, "--workspace-id", String(workspaceId), "--allow-insecure-local-http", "--no-trust-store"],
      { encoding: "utf8", timeout: 180000, env: nativeCommandEnvironment("powershell.exe", { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: upgradeBootstrap.plaintextToken }) });
      if (upgrade.error || upgrade.status !== 0) {
        throw installerFailure("product installer re-run must activate the candidate through its upgrade path", upgrade, performance.now() - upgradeStart, installerFailureCode);
      }
      const upgradedAt = Date.now();
      checkpoint?.journeyStep("upgrade-service");
      assert.notEqual(ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId"), preUpgradeServicePid,
        "installer upgrade path must restart the real service host");
      checkpoint?.journeyStep("upgrade-state");
      assert.deepEqual(fs.readFileSync(path.join(configDir, "config.json")), preUpgradeConfig, "installer re-run must preserve operator configuration");
      assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex"), credentialDigest);
      checkpoint?.journeyStep("upgrade-heartbeat");
      // A heartbeat sent by the previous agent during the installation does not count.
      // The new agent removes the token file before its first heartbeat.
      await waitUntil(async () => { const row = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0]; return row && Date.parse(row.last_seen_at) > upgradedAt; });
      assert.ok(fs.existsSync(path.join(workDir, "app/bin/tokentimer-agent.js")));
      checkpoint?.journeyStep("upgrade-token-file");
      assert.equal(fs.existsSync(path.join(configDir, "bootstrap.env")), false, "existing credential startup must remove the newly staged bootstrap environment");
      lastSeenBeforeRestart = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0].last_seen_at;
      checkpoint?.journeyStep(null);
      sourceJunctionProof=await runNamedScenario(sourceJunction.SCENARIO,()=>sourceJunction.qualify({receipt:installedPathReceipt,configDir,packageDir:candidateRoot,ps,pool,workspaceId,agentId,installerFixture,baseUrl,createBootstrap,waitUntil,thumbprint,domain,port,roots}));
      // The elevated installer must reject an unreadable file while hashing the source, before staging.
      const unreadableFixture = path.join(candidateRoot, "qualification-copy-denied.txt");
      fs.writeFileSync(unreadableFixture, "public fixture: staging must fail closed\n");
      const fixturePsPath = unreadableFixture.replace(/'/g, "''");
      const originalFixtureAcl = ps(`(Get-Acl -LiteralPath '${fixturePsPath}').Sddl`);
      const stageServicePid = ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId");
      const stagingBootstrap = await createBootstrap();
      let stagingFailure;
      try {
        ps(`$acl=Get-Acl -LiteralPath '${fixturePsPath}'; $sid=New-Object Security.Principal.SecurityIdentifier('S-1-5-18'); $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AccessControlType]::Deny); $acl.AddAccessRule($rule); Set-Acl -LiteralPath '${fixturePsPath}' -AclObject $acl`);
        assert.throws(() => fs.readFileSync(unreadableFixture), "native SYSTEM file read must actually be denied before invoking the installer");
        stagingFailure = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installerFixture,
          "--api-url", baseUrl, "--workspace-id", String(workspaceId), "--allow-insecure-local-http", "--no-trust-store"],
        { encoding: "utf8", timeout: 180000, env: nativeCommandEnvironment("powershell.exe", { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: stagingBootstrap.plaintextToken }) });
      } finally {
        ps(`$acl=Get-Acl -LiteralPath '${fixturePsPath}'; $acl.SetSecurityDescriptorSddlForm('${originalFixtureAcl.replace(/'/g, "''")}'); Set-Acl -LiteralPath '${fixturePsPath}' -AclObject $acl`);
        fs.rmSync(unreadableFixture);
      }
      assert.ifError(stagingFailure.error);
      assert.notEqual(stagingFailure.status, 0);
      assert.equal(stagingFailure.signal, null);
      assert.ok(refusedUnreadableSource(stagingFailure.stderr), "Expected the installer to refuse the unreadable source fixture before staging");
      assert.deepEqual(fs.readdirSync(workDir).filter((name) => /^app\.(staging|previous)\./.test(name)), []);
      assert.equal(ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId"), stageServicePid,
        "staging failure must not replace or restart the healthy previous service");
      assert.deepEqual(fs.readFileSync(path.join(configDir, "config.json")), preUpgradeConfig);
      assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex"), credentialDigest);
      assert.deepEqual(fs.readFileSync(path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe")), fs.readFileSync(host));
      // Malformed selected helpers must be refused before touching the running
      // service or activating any staging tree. Native protocol health remains a
      // separate valid-PE control below.
      if ((process.env.CERTOPS_WINDOWS_KEY_PROFILE || "rsa-2048") === "rsa-2048") {
        const identity = () =>
          ps(
            "$s=Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\";$p=Get-CimInstance Win32_Process -Filter (\"ProcessId=\"+$s.ProcessId);@{pid=[int]$s.ProcessId;created=$p.CreationDate.ToUniversalTime().ToString('o');executable=$p.ExecutablePath;path=$s.PathName;state=$s.State}|ConvertTo-Json -Compress",
          );
        const originalIdentity = identity(),
          originalPin = fs.readFileSync(path.join(configDir, "signing-key-pin.json"));
        const originalInstalledHost = fs.readFileSync(
          path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe"),
        );
        const custody = () =>
            JSON.parse(
              ps(
                `$c=Get-Item 'Cert:\\LocalMachine\\My\\${deployedThumbprint}';$k=$null;try{$k=${privateKeyGetter};@{der=[Convert]::ToBase64String($c.RawData);container=$k.Key.KeyName;provider=$k.Key.Provider.Provider;machine=$k.Key.IsMachineKey;exportPolicy=[string]$k.Key.ExportPolicy;bits=$k.KeySize}|ConvertTo-Json -Compress}finally{if($k){$k.Dispose()};$c.Dispose()}`,
              ),
            ),
          originalCustody = custody();
        const peerFingerprint = () =>
          new Promise((resolve, reject) => {
            const socket = tls.connect(
              {
                host: "127.0.0.1",
                port,
                servername: domain,
                ca: roots.map((root) => root.pem),
                rejectUnauthorized: true,
              },
              () => {
                try {
                  assert.equal(socket.authorized, true);
                  resolve(socket.getPeerCertificate().fingerprint256);
                } catch (error) {
                  reject(error);
                } finally {
                  socket.destroy();
                }
              },
            );
            socket.once("error", reject);
            socket.setTimeout(10000, () =>
              socket.destroy(new Error("Preactivation refusal TLS deadline")),
            );
          });
        const originalPeer = await peerFingerprint();
        for (const kind of ["tokentimer-agent-host", "tokentimer-adcs-chain"])
          for (const fault of ["missing", "truncated", "wrong-architecture"]) {
            const selected = path.join(candidateRoot, "bin", `${kind}-amd64.exe`),
              before = fs.readFileSync(selected),
              bootstrap = await createBootstrap();
            try {
              if (fault === "missing") fs.unlinkSync(selected);
              else if (fault === "truncated")
                fs.writeFileSync(selected, before.subarray(0, 64));
              else
                fs.copyFileSync(
                  path.join(candidateRoot, "bin", `${kind}-arm64.exe`),
                  selected,
                );
              const refused = spawnSync(
                "powershell.exe",
                [
                  "-NoProfile",
                  "-NonInteractive",
                  "-ExecutionPolicy",
                  "Bypass",
                  "-File",
                  installerFixture,
                  "--api-url",
                  baseUrl,
                  "--workspace-id",
                  String(workspaceId),
                  "--allow-insecure-local-http",
                  "--no-trust-store",
                ],
                {
                  encoding: "utf8",
                  timeout: 180000,
                  env: nativeCommandEnvironment("powershell.exe", {
                    TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: bootstrap.plaintextToken,
                  }),
                },
              );
              assert.ifError(refused.error);
              assert.notEqual(refused.status, 0);
              assert.ok(
                /native package preflight failed before installation changes/.test(
                  `${refused.stdout}\n${refused.stderr}`,
                ),
                "Malformed helper must reach preactivation refusal",
              );
              assert.equal(
                identity() === originalIdentity,
                true,
                "Preactivation refusal changed the running service identity",
              );
              assert.ok(
                fs
                  .readFileSync(
                    path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe"),
                  )
                  .equals(originalInstalledHost),
                "Preactivation refusal changed installed helper bytes",
              );
              assert.ok(
                require("node:util").isDeepStrictEqual(custody(), originalCustody),
                "Preactivation refusal changed native certificate/key custody",
              );
              assert.equal(
                await peerFingerprint(),
                originalPeer,
                "Preactivation refusal changed trusted TLS",
              );
              assert.ok(
                fs
                  .readFileSync(path.join(configDir, "config.json"))
                  .equals(preUpgradeConfig),
              );
              assert.ok(
                fs
                  .readFileSync(path.join(configDir, "signing-key-pin.json"))
                  .equals(originalPin),
              );
              assert.equal(
                crypto
                  .createHash("sha256")
                  .update(fs.readFileSync(credentialFile))
                  .digest("hex"),
                credentialDigest,
              );
              assert.equal(
                (
                  await pool.query(
                    "SELECT status FROM certops_agent_bootstrap_tokens WHERE workspace_id=$1 AND id=$2",
                    [workspaceId, bootstrap.token.id],
                  )
                ).rows[0].status,
                "active",
              );
              assert.equal(
                fs
                  .readdirSync(workDir)
                  .some((name) => /^app\.(?:staging|previous)\./.test(name)),
                false,
                "Preactivation refusal must not create swap directories",
              );
            } finally {
              fs.writeFileSync(selected, before);
            }
          }
      }
      // A real, architecture-valid chain helper is not an SCM host. It passes PE
      // validation but fails the service protocol, preserving health-check rollback.
      // Only the extracted disposable candidate is sabotaged; the archive and
      // previously installed bytes remain the checked candidate.
      const intactCandidateHost = fs.readFileSync(host);
      const rollbackBootstrap = await createBootstrap();
      let failedUpgrade;
      try {
        fs.copyFileSync(path.join(candidateRoot,"bin/tokentimer-adcs-chain-amd64.exe"),host);
        failedUpgrade = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installerFixture,
          "--api-url", baseUrl, "--workspace-id", String(workspaceId), "--allow-insecure-local-http", "--no-trust-store"],
        { encoding: "utf8", timeout: 180000, env: nativeCommandEnvironment("powershell.exe", { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: rollbackBootstrap.plaintextToken }) });
      } finally { fs.writeFileSync(host, intactCandidateHost); }
      assert.ifError(failedUpgrade.error);
      assert.notEqual(failedUpgrade.status, 0, "valid PE with the wrong runtime service protocol must fail upgrade qualification");
      assert.ok(/rolled back to the previous version/.test(`${failedUpgrade.stdout}\n${failedUpgrade.stderr}`),
        "failure must reach the product health-check rollback, not an unrelated prerequisite error");
      assert.deepEqual(fs.readFileSync(path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe")), intactCandidateHost,
        "rollback must restore exact previously installed native helper bytes");
      assert.deepEqual(fs.readFileSync(path.join(configDir, "config.json")), preUpgradeConfig);
      assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex"), credentialDigest);
      await waitUntil(() => ps("[string](Get-Service -Name TokenTimerAgent).Status") === "Running");
      await waitUntil(async () => { const row = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0]; return row && Date.parse(row.last_seen_at) > Date.parse(lastSeenBeforeRestart); });
      lastSeenBeforeRestart = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0].last_seen_at;
    }
    // Negative startup and crash fixtures own the restart decision; suppress
    // installer recovery so independent observations cannot race a 5s restart.
    command("sc.exe", ["failure", "TokenTimerAgent", "reset=", "60", "actions=", ""]);
    ps("$s=Get-Service -Name TokenTimerAgent; Stop-Service -Name TokenTimerAgent; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))");
    const persistedConfigPath = path.join(configDir, "config.json");
    const persistedConfig = fs.readFileSync(persistedConfigPath);
    const serviceLog = path.join(configDir, "host.log");
    const inconsistentConfig = JSON.parse(persistedConfig.toString("utf8"));
    delete inconsistentConfig.agentId;
    try {
      for (const startupFailure of [
        { content: "{", expected: /failed to parse/, name: "malformed configuration" },
        { content: JSON.stringify(inconsistentConfig), expected: /stored credential but no agentId/, name: "inconsistent registered identity" },
      ]) {
      const previousLogSize = fs.existsSync(serviceLog) ? fs.statSync(serviceLog).size : 0;
      fs.writeFileSync(persistedConfigPath, startupFailure.content);
      // Start may race the immediate child failure. Require independently
      // observed STOPPED and new parse evidence instead of its transient code.
      spawnSync("sc.exe", ["start", "TokenTimerAgent"], { encoding: "utf8", timeout: 30000 });
      await waitUntil(() => /STOPPED/.test(command("sc.exe", ["query", "TokenTimerAgent"])) &&
        fs.existsSync(serviceLog) && startupFailure.expected.test(fs.readFileSync(serviceLog).subarray(previousLogSize).toString("utf8")), 30000);
      assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex"), credentialDigest,
        `${startupFailure.name} must preserve the real registered credential`);
      assert.ok(command("netsh.exe", ["http", "show", "sslcert", `hostnameport=${domain}:${port}`]).toLowerCase().includes(thumbprint.toLowerCase()),
        "failed agent startup must preserve the already-deployed certificate binding");
      assert.equal((await pool.query("SELECT COUNT(*)::int AS count FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0].count, 1,
        "refused startup must not duplicate the registered identity");
      }
    } finally { fs.writeFileSync(persistedConfigPath, persistedConfig); }
    configEncodingProof = await runNamedScenario(configEncoding.SCENARIO, async () => {
      try {
        return await configEncoding.qualifyConfigEncoding({
          receipt: installedPathReceipt, configDir, ps, pool, workspaceId, agentId,
          thumbprint, domain, port, roots, checkpoint,
        });
      } catch (error) {
        // A failed node:test subtest can resolve without returning proof.
        // Preserve the original step before the guarded cleanup runs.
        checkpoint?.fail(error);
        throw error;
      }
    });
    assert.ok(configEncodingProof, "Installed configuration refusal proof required");
    checkpoint?.journeyStep(null);
    command("sc.exe",["stop","TokenTimerAgent"]);
    await waitUntil(()=>/STOPPED/.test(command("sc.exe",["query","TokenTimerAgent"])));
    retentionConfigProof = await runNamedScenario(retentionConfig.SCENARIO, () => retentionConfig.qualifyRetentionConfig({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,agentId,thumbprint,domain,port,roots}));
    command("sc.exe",["stop","TokenTimerAgent"]);
    await waitUntil(()=>/STOPPED/.test(command("sc.exe",["query","TokenTimerAgent"])));
    credentialRefusalProof = await runNamedScenario(credentialRefusal.SCENARIO, () => credentialRefusal.qualifyCredentialRefusal({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,agentId,thumbprint,domain,port,roots}));
    command("sc.exe",["stop","TokenTimerAgent"]);
    await waitUntil(()=>/STOPPED/.test(command("sc.exe",["query","TokenTimerAgent"])));
    weakAclProof=await runNamedScenario(weakAcl.SCENARIO,()=>weakAcl.qualify({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,agentId,thumbprint,domain,port,roots}));
    if(!stoppedOfflineOnly){
      command("sc.exe",["stop","TokenTimerAgent"]);
      await waitUntil(()=>/STOPPED/.test(command("sc.exe",["query","TokenTimerAgent"])));
      signingPinRefusalProof=await runNamedScenario(signingPinRefusal.SCENARIO,()=>signingPinRefusal.qualifySigningPinRefusal({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,agentId,thumbprint,domain,port,roots}));
    }
    await waitUntil(async () => { const row = (await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId])).rows[0]; return row && Date.parse(row.last_seen_at) > Date.parse(lastSeenBeforeRestart); });
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex") === credentialDigest, true, "service restart must reuse its persisted credential without bootstrap");
    const afterRestart = await new Promise((resolve, reject) => { const connection = tls.connect({ host: "127.0.0.1", port, servername: domain, ca: roots.map((root) => root.pem), rejectUnauthorized: true }, () => { resolve(connection.getPeerCertificate().fingerprint256); connection.end(); }); connection.once("error", reject); connection.setTimeout(10000, () => connection.destroy(new Error("Restart IIS TLS timeout"))); });
    assert.equal(afterRestart, observed.fingerprint256, "agent restart must leave deployed IIS certificate intact");
    const managed = (await pool.query("SELECT mc.profile_id,mc.not_after,cp.renew_before_days,cp.public_metadata FROM managed_certificates mc LEFT JOIN certificate_profiles cp ON cp.workspace_id=mc.workspace_id AND cp.id=mc.profile_id WHERE mc.workspace_id=$1 AND mc.id=$2", [workspaceId, certificateId])).rows[0];
    assert.ok(managed, "issued managed certificate must persist");
    assert.ok(managed.profile_id, "successful issuance must derive a renewal profile");
    const profile = managed.public_metadata?.renewalProfile;
    assert.equal(profile?.target?.type, "windows-iis");
    assert.equal(profile.target.store, "My");
    assert.equal(profile.target.binding.site, site);
    assert.equal(profile.target.binding.port, port);
    assert.equal(profile.acme.commandRef, "qualification-acmesh");
    assert.equal(profile.keyAlgorithm, keyProfile.keyAlgorithm);
    assert.equal(profile.keySize, keyProfile.keySize);
    assert.equal(profile.ca.endpoint, caEndpoint.href);
    assert.equal(profile.dns.provider, "pebble-challtestsrv");
    assert.equal(managed.renew_before_days, null, "The derived IIS profile must inherit the worker policy");
    const automation = await pool.query("SELECT 1 FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL AND automation_enabled=TRUE", [workspaceId, certificateId]);
    assert.equal(automation.rows.length, 1, "derived profile must enable the active management period");
    if(stoppedOfflineOnly){
      stoppedOfflineResult=await runNamedScenario(require("./helpers/certops-windows-stop-offline-proof").SCENARIO,()=>stoppedOffline.qualifyStoppedOffline({receipt:installedPathReceipt,configDir,ps,powershell:path.join(process.env.SystemRoot,"System32/WindowsPowerShell/v1.0/powershell.exe"),run:command,pool,workspaceId,certificateId,agentId,profile,publicSession,ownedJobs,ownedObservers:ownedStopObservers,waitUntil,outputPrivacy,thumbprint,domain,port,roots,
        armDns, barrierObserved, releaseDns,
      }));
      deployedThumbprint=stoppedOfflineResult.latestThumbprint;
      return;
    }
    deployImport = await dryRun.prepareDeployImport({
      pool, workspaceId, userId, certificateId, issueRef: input.body.idempotencyKey, raw: observed.raw, domain, thumbprint,
    });
    await dryRun.qualifyCertificateDryRun({repoRoot,pool,workspaceId,userId,agentId,certificateId,deployCertificateId:deployImport.id,configDir,domain,port,roots,thumbprint,initialJobId:job.id,issuePayload:input.body.payload,profile,powershell:ps,run:command,waitUntil,ownedJobs,dnsRequestCount:requestCount});
    const iisRefusal = require("./helpers/certops-windows-installed-iis-refusal");
    installedIisRefusalProof = await runNamedScenario(iisRefusal.scenarioName, () => iisRefusal.qualify({publicSession,pool,workspaceId,certificateId:deployImport.id,initialJobId:job.id,configDir,domain,site,port,roots,thumbprint,powershell:ps,run:command,waitUntil,ownedJobs,shadowRegistry:ownedIisRefusalShadows,acmeReceiptDirectory:outputPrivacy.directory,dnsRequestCount:requestCount}));
    const reuseHelper = require("./helpers/certops-windows-key-reuse-refusal");
    keyReuseRefusalProof = await runNamedScenario(reuseHelper.scenarioName, () => reuseHelper.qualifyKeyReuseRefusal({publicSession,pool,workspaceId,certificateId,profileId:managed.profile_id,configDir,domain,port,roots,thumbprint,powershell:ps,run:command,dnsRequestCount:requestCount}));
    reuseHelper.verifyProof(keyReuseRefusalProof);
    multiTargetAdmissionProof=await runNamedScenario(multiTargetAdmission.SCENARIO,()=>multiTargetAdmission.qualify({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,certificateId,profileId:managed.profile_id,agentId,publicSession,dnsRequestCount:requestCount,acmeReceiptDirectory:outputPrivacy.directory,ownedJobs,thumbprint,domain,port,roots}));
    checkpoint?.journeyStep("wrong-key");
    await require("./helpers/certops-windows-wrong-leaf").qualifyWrongLeaf({publicSession,pool,workspaceId,agentId,certificateId,configDir,workDir,repoRoot,domain,port,roots,thumbprint,powershell:ps,run:command,waitUntil,ownedJobs});
    const worker = await import(require("node:url").pathToFileURL(path.join(repoRoot, "apps/worker/src/certops-worker.js")).href);
    const renewals = require("./helpers/certops-windows-two-renewals");
    const { adaptive, scheduled: schedulerEnv } = renewals.renewalEnvironments(worker, process.env);
    checkpoint?.journeyStep("adaptive-window");
    await renewals.sweep(worker, pool, adaptive);
    const premature = await pool.query("SELECT 1 FROM certificate_jobs WHERE workspace_id=$1 AND subject_id=$2 AND operation='renew' AND source='automation'", [workspaceId, String(certificateId)]);
    assert.equal(premature.rowCount, 0, "The adaptive policy must not renew a fresh six-day leaf");
    checkpoint?.journeyStep("first-renewal");
    const scheduled = await renewals.sweep(worker, pool, schedulerEnv);
    assert.ok(scheduled.created > 0, "No first renewal was scheduled");
    const renewalJob = await waitUntil(async () => (await pool.query("SELECT id,status,payload FROM certificate_jobs WHERE workspace_id=$1 AND subject_id=$2 AND operation='renew' AND source='automation' ORDER BY created_at DESC LIMIT 1", [workspaceId, String(certificateId)])).rows[0]);
    ownedJobs.push(renewalJob.id);
    assert.ok(renewalJob.payload?.renewalProfile, "worker renewal must carry persisted renewal profile");
    await waitUntil(async () => { const row = (await pool.query("SELECT status FROM certificate_jobs WHERE id=$1", [renewalJob.id])).rows[0]; if (["failed", "rejected", "cancelled"].includes(row?.status)) throw new Error(`Windows real renewal terminated ${row.status}`); return row?.status === "succeeded"; });
    let renewed = await new Promise((resolve, reject) => { const connection = tls.connect({ host: "127.0.0.1", port, servername: domain, ca: roots.map((root) => root.pem), rejectUnauthorized: true }, () => { resolve(connection.getPeerCertificate()); connection.end(); }); connection.once("error", reject); connection.setTimeout(10000, () => connection.destroy(new Error("Renewed IIS TLS timeout"))); });
    assert.notEqual(renewed.fingerprint256, observed.fingerprint256, "unattended renewal must replace served leaf");
    deployedThumbprint = renewed.fingerprint.replace(/:/g, "");
    assert.equal(new crypto.X509Certificate(renewed.raw).checkHost(domain), domain);
    assert.ok(command("netsh.exe", ["http", "show", "sslcert", `hostnameport=${domain}:${port}`]).toLowerCase().includes(deployedThumbprint.toLowerCase()), "renewal must update native binding");
    assert.equal(ps(`[bool](Test-Path 'Cert:\\LocalMachine\\My\\${thumbprint}')`), "True", "superseded issued certificate must survive its rollback window");
    assert.ok((await pool.query("SELECT 1 FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2", [workspaceId, renewalJob.id])).rows.length, "unattended renewal evidence must persist");
    checkpoint?.journeyStep("second-renewal");
    const twoRenewals = await renewals.qualifyTwoRenewals({repoRoot,pool,workspaceId,certificateId,configDir,domain,port,site,roots,initialPeer:observed,firstPeer:renewed,initialManaged:managed,profile,firstRenewalJobId:renewalJob.id,worker,schedulerEnv,powershell:ps,run:command,waitUntil,ownedJobs,keyProfile});
    renewed = twoRenewals.latestPeer;
    deployedThumbprint = twoRenewals.latestThumbprint;

    await storeQualification.qualify({
      pool, workspaceId, agentId, publicSession, domain: storeDomain, caEndpoint: caEndpoint.href,
      ps, worker, waitUntil, keyProfile, ownedJobs, state: storeState,
    });
    fs.writeFileSync(path.join(repoRoot, "qualification-results/windows-store-renewal-groups.json"),
      JSON.stringify({ candidate: process.env.GITHUB_SHA, installed: true, renewed: true,
        distinctToken: true, retainedGroups: 2, endpointAlert: "pending" }), { flag: "wx" });

    checkpoint?.journeyStep("streamed-logs");
    const logs = await waitUntil(async () => { const rows = (await pool.query("SELECT message,fields,redaction_count FROM certops_agent_job_log WHERE workspace_id=$1 AND job_id=$2 ORDER BY seq", [workspaceId, job.id])).rows; return rows.length ? rows : null; });
    const serializedLogs = JSON.stringify(logs);
    assert.equal(serializedLogs.includes(plaintextToken), false, "bootstrap credential must not persist in streamed logs");
    assert.equal(/BEGIN (?:RSA |EC )?PRIVATE KEY/.test(serializedLogs), false, "private key material must not persist in streamed logs");
    // Pause the next genuine DNS mutation outside the agent. By this point
    // its real CNG key exists and the local mutation journal is durable.
    checkpoint?.journeyStep("interrupted-renewal");
    armDns();
    const interruptionSweep = await renewals.sweep(worker, pool, schedulerEnv);
    assert.ok(interruptionSweep.created > 0, "No interruption job was scheduled");
    const interruptedJob = await waitUntil(async () => (await pool.query("SELECT id,status,attempt_count FROM certificate_jobs WHERE workspace_id=$1 AND subject_id=$2 AND operation='renew' AND source='automation' AND idempotency_key=$3", [workspaceId, String(certificateId), twoRenewals.nextGenerationKey])).rows[0]);
    ownedJobs.push(interruptedJob.id);
    await waitUntil(barrierObserved);
    const journalDir = path.join(configDir, "job-journal");
    const readInterrupted = () => fs.existsSync(journalDir) ? fs.readdirSync(journalDir).filter((name) => name.endsWith(".json")).map((name) => JSON.parse(fs.readFileSync(path.join(journalDir, name), "utf8"))).find((row) => row.jobId === interruptedJob.id && row.windowsCngContainerName) : null;
    const interrupted = await waitUntil(readInterrupted);
    assert.ok(command("certutil.exe", ["-csp", "Microsoft Software Key Storage Provider", "-key"]).includes(interrupted.windowsCngContainerName), "interruption must follow real native key generation");
    const activeDnsResponses=[...heldResponses];
    assert.ok(activeDnsResponses.length>0,"Actual held DNS response required for active SCM controls");
    const interruptedPaths=fs.readdirSync(journalDir).filter(name=>name.endsWith(".json")).filter(name=>{const row=JSON.parse(fs.readFileSync(path.join(journalDir,name),"utf8"));return row.jobId===interruptedJob.id&&row.claimId===interrupted.claimId;});
    assert.equal(interruptedPaths.length,1,"Exact current-claim mutation journal required");
    activeServiceControlProof=await runNamedScenario(activeServiceControls.SCENARIO,()=>activeServiceControls.qualifyActiveServiceControls({receipt:installedPathReceipt,configDir,ps,pool,workspaceId,agentId,jobId:interruptedJob.id,journalPath:path.join(journalDir,interruptedPaths[0]),journal:interrupted,barrierObserved:()=>barrierObserved()&&heldResponses.size===activeDnsResponses.length&&activeDnsResponses.every(response=>heldResponses.has(response)&&!response.destroyed),thumbprint:deployedThumbprint,domain,port,roots}));
    const ownedProcess = require("./helpers/certops-windows-owned-process");
    await runNamedScenario(ownedProcess.scenarioName, async () => {
    checkpoint?.journeyStep("capture-agent");
    const crashIdentity = ownedProcess.captureInstalledAgentIdentity({
      powershell: ps, workDir, configDir, nodePath: installedPaths.installedNode(installedPathReceipt),
      commandRoots: [path.join(workDir, "app/bin/tokentimer-agent.js"),
        path.join(workDir, "app/bin/tokentimer-agent-host-amd64.exe"),
        configDir, outputPrivacy.directory],
    });
    // Existing-process capture is bounded observation, not retroactive Job containment.
    // Native handles stay retained in the same invocation until every captured child exits.
    checkpoint?.journeyStep("interrupt-agent");
    const nativeCrashProof = ownedProcess.terminateOwnedProcessTree({identity: crashIdentity, run: command});
    await waitUntil(() => /STOPPED/.test(command("sc.exe", ["query", "TokenTimerAgent"])), 20000);
    // The crashed attempt must not trap either subsequent public renewal.
    checkpoint?.journeyStep("release-dns");
    await releaseDns();
    // Advance only this fixture lease deadline after the observed hard
    // crash. A side-effect-capable running attempt must never be requeued.
    checkpoint?.journeyStep("reconcile-lease");
    const crashed = (await pool.query("SELECT status,attempt_count FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [workspaceId, interruptedJob.id])).rows[0];
    assert.equal(crashed.status, "running");
    await pool.query("UPDATE certificate_jobs SET lease_expires_at=NOW()-INTERVAL '1 second' WHERE workspace_id=$1 AND id=$2", [workspaceId, interruptedJob.id]);
    const reaperClient = await pool.connect();
    try {
      const result = await worker.reapExpiredLeases({ client: reaperClient, offlineAfterMs: 1, hardGraceMs: 0 });
      assert.ok(result.failed >= 1);
      assert.equal(result.requeued, 0, "real mutation crash must not be silently retried");
    } finally { reaperClient.release(); }
    const orphaned = (await pool.query("SELECT status,attempt_count,needs_operator_reconciliation FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [workspaceId, interruptedJob.id])).rows[0];
    assert.equal(orphaned.status, "orphaned_unknown_effect");
    assert.equal(orphaned.needs_operator_reconciliation, true);
    assert.equal(orphaned.attempt_count, crashed.attempt_count);
    command("sc.exe", ["start", "TokenTimerAgent"]);
    checkpoint?.journeyStep("reconcile-key");
    await waitUntil(() => readInterrupted()?.windowsCngContainerReconciledAt);
    assert.match(interrupted.windowsCngContainerName,/^tokentimer-[A-Za-z0-9_-]+$/);
    assert.equal(ps(`[string][Security.Cryptography.CngKey]::Exists('${interrupted.windowsCngContainerName}',[Security.Cryptography.CngProvider]::new('Microsoft Software Key Storage Provider'),[Security.Cryptography.CngKeyOpenOptions]::MachineKey)`), "False", "startup must reconcile exact orphaned native key");
    const postCrash = await new Promise((resolve, reject) => { const connection = tls.connect({ host: "127.0.0.1", port, servername: domain, ca: roots.map((root) => root.pem), rejectUnauthorized: true }, () => { resolve(connection.getPeerCertificate().fingerprint256); connection.end(); }); connection.once("error", reject); connection.setTimeout(10000, () => connection.destroy(new Error("Post-crash IIS TLS timeout"))); });
    assert.equal(postCrash, renewed.fingerprint256, "mid-renewal hard crash must preserve prior served certificate");
    assert.equal((await pool.query("SELECT attempt_count FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [workspaceId, interruptedJob.id])).rows[0].attempt_count, crashed.attempt_count, "restart must not repeat an unresolved mutating attempt");
    // Emit public facts only after actual restart/key/TLS and no-replay oracles pass.
    installedCrashProof = ownedProcess.publicProof(nativeCrashProof);
    });
    command("sc.exe", ["failure", "TokenTimerAgent", "reset=", "60", "actions=", "restart/1000"]);
    checkpoint?.journeyStep("verified-rollback");
    const verifiedRollback=await runNamedScenario(verifyRollback.SCENARIO,()=>verifyRollback.qualify({receipt:installedPathReceipt,configDir,ps,run:command,pool,workspaceId,certificateId,agentId,publicSession,ownedJobs,ownedShadows:ownedVerifyRollback,mark:(stage)=>checkpoint?.journeyStep(stage),waitUntil,thumbprint:deployedThumbprint,domain,site,port,roots}));
    verifyRollbackProof=verifiedRollback.proof;renewed=verifiedRollback.latestLeaf;deployedThumbprint=verifiedRollback.latestThumbprint;
    checkpoint?.journeyStep("public-retirement");
    publicRetirementProof = await runNamedScenario(publicRetirement.SCENARIO, () => publicRetirement.qualifyPublicRetirement({receipt:installedPathReceipt,configDir,publicSession,pool,workspaceId,agentId,ps,baseUrl,domain,port,roots,thumbprint:deployedThumbprint}));
    checkpoint?.journeyStep("reregistration");
    await require("./helpers/certops-windows-reregistration").qualifyWindowsReregistration({
      baseUrl, workspaceId, oldAgentId: agentId, pool, createBootstrap,
      packageRoot: path.join(workDir, "app"), workDir, installedPathReceipt,
    });
    checkpoint?.journeyStep("installed-handoff");
    installedHandoffProof=await require("./helpers/certops-windows-installed-handoff").qualifyInstalledStateHandoff({pool,baseUrl,workspaceId,oldAgentId:agentId,installedPathReceipt,publicSession,packageRoot:path.join(workDir,"app"),configDir,workDir,ps,command,waitUntil,domain,site,port,roots,thumbprint:deployedThumbprint,keyProfile,ownedHandoffs});
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex"), credentialDigest,
      "fresh registration in a separate protected state must preserve predecessor credential bytes");
    const afterReregistration = await new Promise((resolve, reject) => { const connection = tls.connect({ host: "127.0.0.1", port, servername: domain, ca: roots.map((root) => root.pem), rejectUnauthorized: true }, () => { resolve(connection.getPeerCertificate().fingerprint256); connection.end(); }); connection.once("error", reject); connection.setTimeout(10000, () => connection.destroy(new Error("Registration preservation TLS timeout"))); });
    assert.equal(afterReregistration, renewed.fingerprint256, "replacement registration must preserve native served certificate");
    const removed = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installerFixture, "--uninstall"],
      { encoding: "utf8", timeout: 180000 });
    assert.equal(removed.status, 0, "actual candidate product uninstaller failed");
    await waitUntil(() => spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status !== 0, 20000);
    assert.equal(fs.existsSync(path.join(workDir, "app")), false, "uninstaller must remove the installed candidate app");
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(credentialFile)).digest("hex"), credentialDigest,
      "product uninstaller must preserve the actual registered credential");
    assert.ok(fs.existsSync(path.join(configDir, "config.json")), "product uninstaller must preserve operator state");
    checkpoint?.journeyStep("output-privacy");
    const outputPrivacyReport=await require("./helpers/certops-windows-output-privacy").verifyOutputPrivacy({pool,workspaceId,jobId:job.id,configDir,proof:outputPrivacy,waitUntil,ps,keyProfile});
    fs.mkdirSync("qualification-results",{recursive:true});fs.writeFileSync(`qualification-results/windows-output-privacy-${process.env.CERTOPS_WINDOWS_KEY_PROFILE||"rsa-2048"}.json`,JSON.stringify(outputPrivacyReport));
    checkpoint?.advance("cleanup");

  } catch (error) {
    journeyFailure = error;
    // Read now: the cleanup below removes these jobs.
    checkpoint?.fail(error, await require("./windows-adoption-retention-journey").readFailureFacts(pool, workspaceId,
      outputPrivacy && { directory: outputPrivacy.directory, runId: outputPrivacy.recipe.runId }));
    throw error;
  } finally {
    // Startup can fail after native holder creation but before its caller gets
    // a return value. The original registry owns drainage; missing restoration
    // remains a sticky barrier before any certificate, service or DB cleanup.
    for(const row of ownedVerifyRollback)if(row.emergencyDrain)await cleanup(()=>row.emergencyDrain());
    if(failedRollbackOnly)failedRollback.assertCleanupSafe(workDir);
    if(commandBarrier&&!commandBarrier.hasArmed()&&commandBarrier.hasOwnershipReceipt())await cleanup(()=>commandBarrier.finish());
    if(aliveGraceOnly)aliveCommand.assertCleanupSafe(workDir);
    const stopObserverErrors=[];
    for(const resource of ownedStopObservers){try{await resource.waitForClose();}catch(error){stopObserverErrors.push(error);}}
    if(stopObserverErrors.length)throw new AggregateError(stopObserverErrors,"Read-only stop observers must close before nativecleanup");
    verifyRollback.assertCleanupSafe(workDir);
    sourceJunction.assertCleanupSafe(workDir);
    if(bindFailureOnly)require("./helpers/certops-windows-bind-interposer").assertCleanupSafe(workDir);
    require("../../packages/agent/scripts/host/credential-weak-acl-fixture").assertCleanupSafe(workDir);
    if(stoppedOffline)stoppedOffline.assertCleanupSafe(workDir);
    publicRetirement.assertCleanupSafe(workDir);
    configEncoding.assertCleanupSafe(workDir);
    multiTargetAdmission.assertCleanupSafe(workDir);
    activeServiceControls.assertCleanupSafe(workDir);
    serviceControls.assertCleanupSafe(workDir);
    // Missing/tampered receipts cannot release unresolved in-memory process ownership.
    require("./helpers/certops-windows-owned-process").assertCleanupSafe(workDir);
    require("./helpers/certops-windows-rename-refusal").assertCleanupSafe(workDir);
    require("./helpers/certops-windows-second-rename").assertCleanupSafe(workDir);
    // Refuse all public/native cleanup after an owned-root replacement.
    installedPaths.assertOwnedRoot(installedPathReceipt);
    // Unknown signed work or shadow ownership must preserve certificate/key,
    // public job and recovery files before any broad parent cleanup.
    require("./helpers/certops-windows-installed-iis-refusal").assertCleanupSafe(ownedIisRefusalShadows);
    for(const resource of ownedHandoffs)await cleanup(()=>resource.close());
    if(ownedHandoffs.some(resource=>resource.hasLiveChild()||resource.hasOwnershipReceipt()))throw new AggregateError([...(journeyFailure?[journeyFailure]:[]),...errors],"Preserve installed Windows fixtures while SCM handoff ownership is unresolved");
    // The uninstall step may have removed the service. Windows PowerShell exits
    // with 1 after an ignored lookup error; a real error still stops the script.
    if (serviceOwned) {
      await cleanup(async () => { ps("$s=Get-Service -Name TokenTimerAgent -ErrorAction SilentlyContinue; if ($s) { if ($s.Status -ne 'Stopped') { Stop-Service -Name TokenTimerAgent }; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20)) }; exit 0"); });
      await cleanup(async () => { if (spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status === 0) { command("sc.exe", ["delete", "TokenTimerAgent"]); await waitUntil(() => spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status !== 0, 20000); } });
    }
    // An uncertain service stop must never authorize endpoint/key destruction.
    // Drain independent transports, then preserve all native/DB/private state.
    if(errors.length){
      if(resultGateway)await cleanup(()=>resultGateway.close());
      if(outputPrivacy)await cleanup(()=>outputPrivacy.close());
      await cleanup(async()=>{for(const response of heldResponses)response.destroy();dnsProxy.closeAllConnections();await new Promise(resolve=>dnsProxy.close(resolve));});
      throw new AggregateError(journeyFailure?[journeyFailure,...errors]:errors,"Preserve native state after uncertain owned service stop");
    }
    if (werSnapshot) await cleanup(async () => { assert.deepEqual(readWerPolicy(), werSnapshot, "Candidate lifecycle must preserve operator WER policy"); });
    await cleanup(async () => { for (const response of heldResponses) response.destroy(); dnsProxy.closeAllConnections(); await new Promise((resolve) => dnsProxy.close(resolve)); });
    if (siteOwned) await cleanup(async () => {
      ps(`Import-Module WebAdministration; if (Test-Path 'IIS:\\Sites\\${site}') { Remove-Website -Name '${site}' }`);
      removeFixtureSniEndpoint(domain, port);
    });
    // A lost HTTP response may precede tracking the actual admitted job. Recover
    // only this run's exact public idempotency identity before native cleanup.
    if(publicIssueInput)await cleanup(async()=>{const rows=(await pool.query("SELECT id,subject_id FROM certificate_jobs WHERE workspace_id=$1 AND idempotency_key=$2",[workspaceId,publicIssueInput.body.idempotencyKey])).rows;assert.ok(rows.length<=1);for(const row of rows){if(!ownedJobs.includes(row.id))ownedJobs.push(row.id);if(certificateId)assert.equal(row.subject_id,certificateId);else certificateId=row.subject_id;}});
    const receipts = path.join(configDir, "windows-cert-store", "issued-containers");
    if (fs.existsSync(receipts)) for (const file of fs.readdirSync(receipts)) await cleanup(async () => {
      const record = JSON.parse(fs.readFileSync(path.join(receipts, file), "utf8"));
      if (String(record.certificateId) !== String(certificateId) &&
          !(storeState.certificate && record.certificateId === storeState.certificate)) return;
      const store = require(path.join(repoRoot, "packages/agent/src/windows-cert-store"));
      const result = record.acceptedThumbprint ? await store.removeCertificateAndKeyContainer({ thumbprint: record.acceptedThumbprint, containerName: record.containerName, store: record.acceptedStore || "My" }) : await store.removeAbandonedKeyContainer({ containerName: record.containerName });
      assert.equal(result.ok, true, "owned agent-issued key cleanup failed");
      assert.ok(!command("certutil.exe", ["-csp", "Microsoft Software Key Storage Provider", "-key"]).includes(record.containerName), "owned issued key remains");
    });
    // The agent records issuance best-effort. Recover only containers whose
    // name embeds this fixture's newly allocated certificate identity if a
    // failure occurred between native key generation and receipt writing.
    if (certificateId) await cleanup(async () => {
      const prefix = `tokentimer-${String(certificateId).replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 64)}-`;
      const leftovers = command("certutil.exe", ["-csp", "Microsoft Software Key Storage Provider", "-key"]).split(/\r?\n/).map((line) => line.trim()).filter((line) => line.startsWith(prefix) && /^[a-f0-9]{8}$/.test(line.slice(prefix.length)));
      for (const containerName of leftovers) {
        const matches = JSON.parse(ps(`$found=@(); Get-ChildItem Cert:\\LocalMachine\\My | ForEach-Object { $c=$_; $k=$null; try { $k=${privateKeyGetter}; if ($k -and $k.Key.KeyName -eq '${containerName}') { $found += $c.Thumbprint } } catch {} finally { if ($k) { $k.Dispose() }; $c.Dispose() } }; ConvertTo-Json -InputObject @($found) -Compress`));
        for (const thumbprint of matches) { assert.match(thumbprint, /^[A-F0-9]{40}$/); ps(`Remove-Item -LiteralPath 'Cert:\\LocalMachine\\My\\${thumbprint}'`); }
        const removed = await require(path.join(repoRoot, "packages/agent/src/windows-cert-store")).removeAbandonedKeyContainer({ containerName });
        assert.equal(removed.ok, true, "partially generated fixture key cleanup failed");
      }
      if (deployedThumbprint) ps(`$p='Cert:\\LocalMachine\\My\\${deployedThumbprint}'; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p }; if (Test-Path -LiteralPath $p) { throw 'Deployed fixture certificate remains' }`);
    });
    // Independently drain the retained transport before refusing destructive
    // database/private-state cleanup after a native failure.
    if(resultGateway)await cleanup(()=>resultGateway.close());
    if(outputPrivacy)await cleanup(()=>outputPrivacy.close());
    if (errors.length) throw new AggregateError(journeyFailure ? [journeyFailure, ...errors] : errors, "Preserve ownership after failed Windows native cleanup", { cause: journeyFailure });
    for (const root of roots) await cleanup(async () => ps(`$p='Cert:\\LocalMachine\\${root.store}\\${root.thumbprint}'; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p }; if (Test-Path -LiteralPath $p) { throw 'Fixture CA trust remains' }`));
    if (errors.length) throw new AggregateError(journeyFailure ? [journeyFailure, ...errors] : errors, "Preserve ownership after failed Windows trust cleanup", { cause: journeyFailure });
    await cleanup(() => storeQualification.removeFixtureRows({ pool, workspaceId, state: storeState }));
    for (const jobId of ownedJobs) for (const table of ["certificate_evidence", "certops_agent_job_log", "certificate_job_log", "certificate_jobs"]) await cleanup(() => pool.query(`DELETE FROM ${table} WHERE workspace_id=$1 AND ${table === "certificate_jobs" ? "id" : "job_id"}=$2`, [workspaceId, jobId]));
    if (storeState.certificate) await cleanup(() => pool.query("DELETE FROM managed_certificates WHERE workspace_id=$1 AND id=$2 AND deployed_agent_id=$3", [workspaceId, storeState.certificate, storeState.agent]));
    if (deployImport) await cleanup(() => dryRun.removeDeployImport(pool, workspaceId, deployImport));
    if (certificateId) await cleanup(() => pool.query("DELETE FROM managed_certificates WHERE workspace_id=$1 AND id=$2", [workspaceId, certificateId]));
    if (publicSession) await cleanup(async () => { assert.equal((await pool.query("SELECT COUNT(*)::int AS count FROM certificate_jobs WHERE requested_by_user_id=$1",[publicSession.userId])).rows[0].count,0,"Retain owned actor until all requesting jobs are removed"); await publicSession.cleanup(); if (publicIssuanceFacts) publicIssuanceFacts.ownedActorCleanup = true; });
    await cleanup(async () => {
      assert.notEqual(spawnSync("sc.exe", ["query", "TokenTimerAgent"]).status, 0, "retain owned files while a service remains");
      if(acmeRoot){
        installedPaths.assertOwnedRoot(acmeRoot);
        const encoded=Buffer.from(acmeRoot.root,"utf8").toString("base64");
        const released=ps(`$root=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}'));$p=@(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($root,[StringComparison]::OrdinalIgnoreCase) -ge 0 });$p.Count -eq 0`);
        assert.equal(released,"True","Preserve ACME state while an owned process may still use it");
        removeOwnedAcmeRoot();
      }
      removeOwnedRootAfterNativeCleanup();
      bundled?.removeSource();
    });
    if(stoppedOfflineOnly&&!journeyFailure&&errors.length===0){
      stoppedOfflineResult.facts.exactOwnedCleanupCompleted=true;
      require("./helpers/certops-windows-stop-offline-proof").verifyProof(stoppedOfflineResult.facts);
      fs.writeFileSync(stoppedOfflineFactsPath,JSON.stringify(stoppedOfflineResult.facts),{flag:"wx"});
    }
    if(aliveGraceOnly&&!journeyFailure&&errors.length===0){aliveGraceResult.facts.exactOwnedCleanupCompleted=true;require("./helpers/certops-windows-alive-grace-proof").verifyProof(aliveGraceResult.facts);fs.writeFileSync(aliveGraceFactsPath,JSON.stringify(aliveGraceResult.facts),{flag:"wx"});}
    if(bindFailureOnly&&!journeyFailure&&errors.length===0){bindFailure.verifyProof(bindFailureResult.proof);fs.writeFileSync(bindFailureFactsPath,JSON.stringify(bindFailureResult.proof),{flag:"wx"});}
    if(failedRollbackOnly&&!journeyFailure&&errors.length===0){failedRollback.verifyProof(failedRollbackResult.proof);fs.writeFileSync(failedRollbackFactsPath,JSON.stringify(failedRollbackResult.proof),{flag:"wx"});}
    if (!bindFailureOnly && !failedRollbackOnly && !aliveGraceOnly && !stoppedOfflineOnly && !historicalSupportingOnly && !journeyFailure && errors.length === 0) {
      require("./helpers/certops-windows-owned-process").verifyPublicProof(installedCrashProof);fs.writeFileSync(crashProofPath,JSON.stringify(installedCrashProof),{flag:"wx"});
      publicRetirement.verifyProof(publicRetirementProof);
      fs.writeFileSync(publicRetirementProofPath,JSON.stringify(publicRetirementProof),{flag:"wx"});
      if(!bundled){sourceJunction.verifyProof(sourceJunctionProof);fs.writeFileSync(sourceJunctionProofPath,JSON.stringify(sourceJunctionProof),{flag:"wx"});}
      weakAcl.verifyProof(weakAclProof);fs.writeFileSync(weakAclProofPath,JSON.stringify(weakAclProof),{flag:"wx"});
      credentialRefusal.verifyProof(credentialRefusalProof);
      signingPinRefusal.verifyProof(signingPinRefusalProof);
      fs.writeFileSync(signingPinRefusalProofPath,JSON.stringify(signingPinRefusalProof),{flag:"wx"});
      fs.writeFileSync(credentialRefusalProofPath,JSON.stringify(credentialRefusalProof),{flag:"wx"});
      retentionConfig.verifyProof(retentionConfigProof);
      fs.writeFileSync(retentionConfigProofPath,JSON.stringify(retentionConfigProof),{flag:"wx"});
      configEncoding.verifyProof(configEncodingProof);
      fs.writeFileSync(configEncodingProofPath,JSON.stringify(configEncodingProof),{flag:"wx"});
      verifyRollback.verifyProof(verifyRollbackProof);
      fs.writeFileSync(verifyRollbackProofPath,JSON.stringify(verifyRollbackProof),{flag:"wx"});
      multiTargetAdmission.verifyProof(multiTargetAdmissionProof);
      fs.writeFileSync(multiTargetAdmissionProofPath,JSON.stringify(multiTargetAdmissionProof),{flag:"wx"});
      activeServiceControls.verifyProof(activeServiceControlProof);
      fs.writeFileSync(activeServiceProofPath,JSON.stringify(activeServiceControlProof),{flag:"wx"});
      serviceControls.verifyProof(serviceControlProof);
      fs.writeFileSync(serviceControlProofPath,JSON.stringify(serviceControlProof),{flag:"wx"});
      installedPaths.verifyProof(installedPathProof,bundled?installedPaths.BUNDLED_SCOPE:installedPaths.SCOPE);
      fs.writeFileSync(installedPathProofPath, JSON.stringify(installedPathProof), { flag: "wx" });
      require("./helpers/certops-windows-installed-iis-refusal").verifyProof(installedIisRefusalProof);fs.writeFileSync(installedIisRefusalProofPath,JSON.stringify(installedIisRefusalProof),{flag:"wx"});
      require("./helpers/certops-windows-key-reuse-refusal").verifyProof(keyReuseRefusalProof);fs.writeFileSync(reuseProofPath,JSON.stringify(keyReuseRefusalProof),{flag:"wx"});
      require("./helpers/certops-windows-public-issuance").verifyPublicIssuanceFacts(publicIssuanceFacts);
      fs.writeFileSync(publicIssueProofPath,JSON.stringify(publicIssuanceFacts),{flag:"wx"});
      require("./helpers/certops-windows-installed-handoff").verifyProof(installedHandoffProof);fs.writeFileSync(handoffProofPath,JSON.stringify(installedHandoffProof),{flag:"wx"});
    }
    if (bundled && !journeyFailure && errors.length === 0) {
      installedPaths.verifyProof(installedPathProof, installedPaths.BUNDLED_SCOPE);
      const fullJourney = !bindFailureOnly && !failedRollbackOnly && !aliveGraceOnly && !stoppedOfflineOnly;
      fs.writeFileSync(bundledFactsPath, JSON.stringify(bundledPackage.bundledFacts({ bundled, scenarios: passedScenarios, fullJourney })), { flag: "wx" });
    }
    if (errors.length) throw new AggregateError(journeyFailure ? [journeyFailure, ...errors] : errors, "Windows real journey owned cleanup failed", { cause: journeyFailure });
  }
};

async function assertBootstrapEnvironmentScrubbed({ pool, workspaceId, agentId, configDir, waitFor = waitUntil, run = command }) {
  // Registration leaves last_seen_at unset. Agent startup finishes the local
  // registration and its scrub attempt before sending an authenticated heartbeat.
  await waitFor(async () => (await pool.query(
    "SELECT 1 FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 AND retired_at IS NULL AND last_seen_at IS NOT NULL",
    [workspaceId, agentId],
  )).rows.length === 1);
  const environment = run("reg.exe", ["query", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\TokenTimerAgent", "/v", "Environment"]);
  assert.equal(/TOKENTIMER_AGENT_BOOTSTRAP_TOKEN(?:_ID)?=/i.test(environment), false,
    "bootstrap credentials must be scrubbed after registration");
  assert.equal(fs.lstatSync(path.join(configDir, "bootstrap.env"), { throwIfNoEntry: false }) === undefined, true,
    "bootstrap file must be removed after registration");
}
module.exports.assertAllCleanupSafe = assertAllCleanupSafe;
module.exports.registerOwnedCleanupRoot = registerOwnedCleanupRoot;
module.exports.writeOwnedInstallerAdapter = writeOwnedInstallerAdapter;
module.exports.installerFailureCode = installerFailureCode;
module.exports.refusedUnreadableSource = refusedUnreadableSource;
module.exports.assertBootstrapEnvironmentScrubbed = assertBootstrapEnvironmentScrubbed;

module.exports.createDnsProxy = createDnsProxy;
