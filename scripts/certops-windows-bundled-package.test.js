"use strict";
// Supporting checks only: no Windows service, certificate or installer runs here.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const bundledPackage = require("../tests/e2e/helpers/certops-windows-bundled-package");
const installed = require("../tests/e2e/helpers/certops-windows-installed-paths");
const root = path.resolve(__dirname, "..");
const read = (file) => fs.readFileSync(path.join(root, file), "utf8").replace(/\r\n/g, "\n");
const WORKFLOWS = [
  ["e2e", "scripts/certops-windows-e2e.js"],
  ["alive-grace", "scripts/certops-windows-alive-grace.js"],
  ["failed-rollback", "scripts/certops-windows-failed-rollback.js"],
  ["installed-bind-failure", "scripts/certops-windows-bind-failure-native.js"],
  ["stop-offline", "scripts/certops-windows-stop-offline.js"],
];

test("the generic package stays the default and an upgrade is never run with the other one", () => {
  assert.equal(bundledPackage.selectedPackage({}), "generic");
  assert.equal(bundledPackage.selectedPackage({ CERTOPS_WINDOWS_PACKAGE: "bundled" }), "bundled");
  assert.equal(bundledPackage.selectedPackage({ CERTOPS_WINDOWS_PACKAGE: "generic", CERTOPS_WINDOWS_HISTORICAL_PACKAGE: "old" }), "generic");
  assert.throws(() => bundledPackage.selectedPackage({ CERTOPS_WINDOWS_PACKAGE: "both" }), /Unknown Windows package/);
  assert.throws(() => bundledPackage.selectedPackage({ CERTOPS_WINDOWS_PACKAGE: "bundled", CERTOPS_WINDOWS_HISTORICAL_PACKAGE: "old" }), /no upgrade/);
});

test("the expected service runs the Node.js of the package only with the bundled package", (t) => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-bundled-"));
  t.after(() => fs.rmSync(parent, { recursive: true, force: true }));
  const folder = path.join(parent, "TokenTimerAgent");
  fs.mkdirSync(folder);
  const receipt = installed.adoptBundledRoot(folder);
  assert.equal(installed.assertOwnedRoot(receipt), true);
  const service = installed.installedService(receipt, path.join(folder, "state"));
  assert.equal(service.node, path.join(folder, "app/runtime/amd64/node.exe"));
  assert.equal(service.entry, path.join(folder, "app/bin/tokentimer-agent.js"));
  assert.equal(installed.installedService({ root: folder }, "state").node, process.execPath);

  assert.throws(() => installed.adoptBundledRoot(parent), assert.AssertionError);
  assert.throws(() => installed.assertOwnedRoot({ ...receipt, bundled: false }), assert.AssertionError);
  assert.throws(() => installed.assertOwnedRoot({ ...receipt, historicalSupportingOnly: undefined }), assert.AssertionError);
  fs.renameSync(folder, `${folder}-old`);
  fs.mkdirSync(folder);
  assert.throws(() => installed.assertOwnedRoot(receipt), /Replaced owned path/);
});

test("the two packages never share an installed-path proof", () => {
  const proof = (scope) => ({ scope, ...Object.fromEntries(installed.FLAGS.map((flag) => [flag, true])) });
  assert.equal(installed.verifyProof(proof(installed.SCOPE)), true);
  assert.equal(installed.verifyProof(proof(installed.BUNDLED_SCOPE), installed.BUNDLED_SCOPE), true);
  assert.throws(() => installed.verifyProof(proof(installed.BUNDLED_SCOPE)));
  assert.throws(() => installed.verifyProof(proof(installed.SCOPE), installed.BUNDLED_SCOPE));
  assert.notEqual(installed.scenarioName, installed.bundledScenarioName);
});

function facts(fullJourney = true) {
  const digest = "a".repeat(64);
  return bundledPackage.bundledFacts({
    bundled: {
      receipt: { root: "C:\\Program Files\\TokenTimerAgent", bundled: true },
      package: { name: "tokentimer-agent-0.0.0-windows-amd64.tgz", version: "0.0.0", sha256: digest, signed: false },
      runtime: { version: "24.0.0", sha256: digest },
    },
    scenarios: [installed.bundledScenarioName],
    fullJourney,
  });
}
test("the report names the unsigned package and lists what does not apply", () => {
  const complete = facts();
  assert.equal(complete.qualification, "none: this package is not signed");
  assert.deepEqual(complete.notApplicable, bundledPackage.NOT_APPLICABLE);
  assert.ok(complete.notApplicable.some((row) => row.scenario === "upgrade-from-v0.21.1"));
  assert.equal(facts(false).notApplicable.length, 1);
  for (const change of [
    (value) => { value.windowsPackage = "generic"; },
    (value) => { value.qualification = "passed"; },
    (value) => { value.package.signed = true; },
    (value) => { value.package.name = "tokentimer-agent-0.0.0.tgz"; },
    (value) => { value.package.sha256 = ""; },
    (value) => { value.service.node = "C:\\Program Files\\nodejs\\node.exe"; },
    (value) => { value.installRoot = "C:\\ProgramData\\TokenTimerAgent"; },
    (value) => { value.scenarios = []; },
    (value) => { value.notApplicable = []; },
    (value) => { value.scenarios.push("upgrade-from-v0.21.1"); },
  ]) {
    const changed = structuredClone(complete);
    change(changed);
    assert.throws(() => bundledPackage.verifyBundledFacts(changed), assert.AssertionError);
  }
});

test("no release suite accepts a report of the bundled package", () => {
  const { slots } = require("./certops-qualification-manifest");
  assert.ok(slots.some((slot) => slot.suite === "real-agent-windows-acme-iis/rsa-2048"));
  assert.ok(slots.every((slot) => !/-bundled(?:\/|$)/.test(slot.suite)));
  const producer = read("scripts/certops-windows-installed-producer.js");
  assert.match(producer, /suite: bundled \? `\$\{SUITE\}-bundled` : SUITE,/);
  assert.match(producer, /bundled \? reportName\.replace\(\/\\\.json\$\/, "-bundled\.json"\) : reportName,/);
  assert.match(read("scripts/certops-windows-e2e.js"), /`real-agent-windows-acme-iis\$\{bundled \? "-bundled" : ""\}\/\$\{keyProfile\}`/);
  assert.match(read("scripts/certops-windows-e2e.js"), /verifyBundledFacts\(facts\);[\s\S]*renameBundledSuites\("qualification-results"\);[\s\S]*?return;/);
});

test("the shared reports of a bundled journey lose the suite names of the generic package", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-reports-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const suites = ["windows-adoption-retention-real", "windows-native-child-output-privacy", "windows-acme-wrong-spki",
    "windows-two-unattended-renewals", "windows-certificate-dry-run"];
  const slots = new Set(require("./certops-qualification-manifest").slots.map((slot) => slot.suite));
  assert.ok(suites.every((suite) => slots.has(suite)));
  suites.forEach((suite, index) => fs.writeFileSync(path.join(directory, `${index}.json`), JSON.stringify({ suite, status: "passed" })));
  fs.writeFileSync(path.join(directory, "summary.json"), JSON.stringify({ kind: "windows-installed-agent-journey" }));
  fs.writeFileSync(path.join(directory, "events.jsonl"), "{}\n{}\n");
  for (let run = 0; run < 2; run++) bundledPackage.renameBundledSuites(directory);
  suites.forEach((suite, index) => assert.deepEqual(
    JSON.parse(fs.readFileSync(path.join(directory, `${index}.json`), "utf8")), { suite: `${suite}-bundled`, status: "passed" }));
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(directory, "summary.json"), "utf8")), { kind: "windows-installed-agent-journey" });
});

for (const [name, program] of WORKFLOWS) test(`${name} workflow offers both packages and keeps their reports apart`, () => {
  const workflow = read(`.github/workflows/certops-windows-${name}.yml`);
  assert.ok(workflow.includes(program));
  const input = workflow.match(/ {6}windows_package:\n(?: {8}.*\n)+/)[0];
  assert.match(input, /default: both\n/);
  assert.deepEqual([...input.matchAll(/^ {10}- (\S+)$/gm)].map((row) => row[1]), ["both", ...bundledPackage.PACKAGES]);
  assert.ok(workflow.includes(`windows_package: \${{ fromJSON(inputs.windows_package == 'both' && '["generic","bundled"]' || format('["{0}"]', inputs.windows_package)) }}`));
  assert.ok(workflow.includes("CERTOPS_WINDOWS_PACKAGE: ${{ matrix.windows_package }}"));
  // The SYSTEM task receives only the variables named here.
  const passed = workflow.match(/foreach \(\$name in @\(([^)]*)\)\)/)[1];
  for (const variable of ["CERTOPS_WINDOWS_PACKAGE", "CERTOPS_WINDOWS_BUNDLE_INPUTS"]) assert.ok(passed.includes(`'${variable}'`));
  const download = workflow.match(/ {6}- name: Download the verified Node\.js archive[^\n]*\n(?: {8}.*\n)+/)[0];
  assert.match(download, /if: matrix\.windows_package == 'bundled'\n/);
  assert.match(download, /node scripts\/windows-bundle\.cjs fetch --out /);
  const artifacts = [...workflow.matchAll(/ {10}name: (\S.*)\n/g)].map((row) => row[1]);
  assert.equal(artifacts.length, 1);
  assert.ok(artifacts[0].endsWith("${{ matrix.windows_package == 'bundled' && '-bundled' || '' }}"));
  for (const step of name === "e2e" ? workflow.split("      - ").filter((text) => /historical/i.test(text.split("\n")[0])) : [])
    assert.match(step, /if: [^\n]*matrix\.windows_package == 'generic'\n/);
});
