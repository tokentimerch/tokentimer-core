"use strict";
/** Windows package with bundled Node.js for the installed-agent journey.
 * Its installer creates C:\Program Files\TokenTimerAgent itself and refuses a
 * machine that already has it. The journey therefore installs first, stops the
 * service, writes its configuration and starts the service again. The generic
 * package gets its configuration before the installation. The package built here
 * is never signed, so its report cannot qualify a release. */
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { installerFailure } = require("./certops-windows-native-checkpoint");
const installedPaths = require("./certops-windows-installed-paths");
const PACKAGES = Object.freeze(["generic", "bundled"]);
const FACTS_NAME = "windows-bundled-package-facts.json";
// What the journey does with the generic package only. These rows are reported
// as not applicable, never as passed.
const FIXED_FOLDER = Object.freeze({
  scenario: "installed-unicode-spaces-literal-brackets-root",
  reason: "the installer always uses C:\\Program Files\\TokenTimerAgent",
});
const NO_UPGRADE = "the installer refuses an installed agent, so there is no upgrade";
const NOT_APPLICABLE = Object.freeze([
  FIXED_FOLDER,
  ...[
    "upgrade-from-v0.21.1",
    "application-replacement-and-refused-renames",
    "installer-run-over-an-installed-agent",
    "source-junction-unreadable-file-and-invalid-helper-refused-during-an-upgrade",
    "failed-upgrade-rollback",
  ].map((scenario) => Object.freeze({ scenario, reason: NO_UPGRADE })),
]);

function selectedPackage(environment = process.env) {
  const value = environment.CERTOPS_WINDOWS_PACKAGE || "generic";
  assert.ok(PACKAGES.includes(value), "Unknown Windows package");
  assert.ok(value === "generic" || !environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE,
    "The package with bundled Node.js has no upgrade from an earlier version");
  return value;
}
const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

/** Installs the package with its own unmodified installer and stops the service. */
async function installBundledPackage({
  ps, command, repoRoot, baseUrl, workspaceId, bootstrapToken, waitUntil,
  registerOwnedRoot, commandEnvironment, installerFailureCode, checkpoint,
}) {
  const packageScripts = path.join(repoRoot, "packages/agent/scripts");
  const inputs = process.env.CERTOPS_WINDOWS_BUNDLE_INPUTS;
  assert.ok(inputs && fs.statSync(inputs).isDirectory(), "Verified Node.js archive required to build the package");
  const root = path.join(process.env.ProgramFiles, "TokenTimerAgent");
  assert.equal(fs.existsSync(root), false, "Refuse an existing agent folder");

  checkpoint?.advance("candidate-pack");
  const source = installedPaths.createProtectedOwnedRoot(ps, path.join(packageScripts, "install-agent.ps1"));
  const removeSource = registerOwnedRoot(source.root);
  const [archive, ...others] = require(path.join(packageScripts, "pack-release")).main([
    "--windows-runtime-dir", inputs, "--windows-architecture", "amd64", "--out-dir", path.join(source.root, "release-package"),
  ]).windowsArchives;
  assert.ok(archive.architecture === "amd64" && others.length === 0);
  assert.equal(require("../../../packages/agent/scripts/host/package-fixture").verifyArchiveDigest(archive.archive, `${archive.archive}.sha256`), archive.sha256);
  const extracted = path.join(source.root, "candidate-package");
  fs.mkdirSync(extracted);
  command("tar.exe", ["-xzf", archive.archive, "-C", extracted]);
  const candidateRoot = path.join(extracted, "package");
  const { RUNTIMES, VERSION } = require(path.join(packageScripts, "windows-runtime-package"));
  assert.equal(sha256(path.join(candidateRoot, "runtime/amd64/node.exe")), RUNTIMES.amd64.sha256, "The package must contain the pinned Node.js");

  checkpoint?.advance("scm-install");
  const installer = path.join(candidateRoot, "scripts/install-agent.ps1");
  const installStart = performance.now();
  const installed = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", installer,
    "--api-url", baseUrl, "--workspace-id", String(workspaceId), "--allow-insecure-local-http"],
  { encoding: "utf8", timeout: 300000, env: commandEnvironment("powershell.exe", { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: bootstrapToken }) });
  if (installed.status !== 0) {
    throw installerFailure("The installer of the package with bundled Node.js failed", installed, performance.now() - installStart, installerFailureCode);
  }
  checkpoint?.advance("scm-activation");
  const receipt = installedPaths.adoptBundledRoot(root);
  checkpoint?.advance("enrollment");
  const config = path.join(root, "state/config.json");
  const agentId = await waitUntil(() => JSON.parse(fs.readFileSync(config, "utf8")).agentId);
  return {
    receipt, agentId, candidateRoot, installer, removeSource,
    archiveSha256: archive.sha256,
    package: {
      name: path.basename(archive.archive), version: JSON.parse(fs.readFileSync(path.join(candidateRoot, "package.json"), "utf8")).version,
      sha256: archive.sha256, signed: false,
    },
    runtime: { version: VERSION, sha256: RUNTIMES.amd64.sha256 },
  };
}

/** Facts of a completed journey, read again by the program that started it. */
function bundledFacts({ bundled, scenarios, fullJourney }) {
  const facts = {
    windowsPackage: "bundled",
    qualification: "none: this package is not signed",
    package: bundled.package,
    installRoot: bundled.receipt.root,
    service: { node: installedPaths.installedNode(bundled.receipt), nodeVersion: bundled.runtime.version, nodeSha256: bundled.runtime.sha256 },
    scenarios,
    notApplicable: fullJourney ? NOT_APPLICABLE : [FIXED_FOLDER],
  };
  verifyBundledFacts(facts);
  return facts;
}
function verifyBundledFacts(facts) {
  assert.equal(facts?.windowsPackage, "bundled");
  assert.equal(facts.qualification, "none: this package is not signed");
  assert.equal(facts.package?.signed, false);
  assert.match(facts.package.name, /^tokentimer-agent-.+-windows-amd64\.tgz$/);
  for (const digest of [facts.package.sha256, facts.service?.nodeSha256]) assert.match(digest, /^[a-f0-9]{64}$/);
  assert.equal(path.win32.normalize(facts.service.node).toLowerCase(),
    path.win32.join(facts.installRoot, "app\\runtime\\amd64\\node.exe").toLowerCase());
  assert.equal(facts.installRoot.toLowerCase(), "c:\\program files\\tokentimeragent");
  assert.ok(Array.isArray(facts.scenarios) && facts.scenarios.includes(installedPaths.bundledScenarioName));
  assert.ok(facts.notApplicable.length > 0 && facts.notApplicable.every((row) => row.scenario && row.reason && !facts.scenarios.includes(row.scenario)));
  return true;
}
/** Release collection recognizes a report by its suite name. The shared helpers
 * write the name of the generic package, so no report here may keep it. */
function renameBundledSuites(directory) {
  for (const name of fs.readdirSync(directory).filter((file) => file.endsWith(".json"))) {
    const file = path.join(directory, name);
    const report = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!report.suite || report.suite.endsWith("-bundled")) continue;
    fs.writeFileSync(file, JSON.stringify({ ...report, suite: `${report.suite}-bundled` }));
  }
}

module.exports = { PACKAGES, FACTS_NAME, NOT_APPLICABLE, selectedPackage, installBundledPackage, bundledFacts, verifyBundledFacts, renameBundledSuites };
