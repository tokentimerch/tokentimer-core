"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const registry = require("../tests/fixtures/release-upgrade-qualification.json");

const currentSchemaVersion = 5;
const historicalPathId = "core-0.21.1-to-0.22-source";
const historicalV4Fingerprint = "sha256:597c52b1b4ca5f08a754ab3da93e8bbe0876d5e4c96fc2ba691f8e10cbc0560f";
const legacySamlGap = { id: "saml-login-continuity", status: "NOT RUN", reason: "requires-a-separate-signed-saml-browser-rehearsal" };
// The runtime revisions and their lockfile are already pinned. Hash the
// separate harness and its fixtures so a receipt identifies the checks it ran.
const harnessFiles = [
  "scripts/verify-release-upgrade-evidence.cjs",
  "tests/fixtures/certops-docs-examples.js",
  "tests/fixtures/release-upgrade-qualification.json",
  "tests/helpers/keycloak-sso-fixture.cjs",
  "tests/helpers/release-upgrade-certops.cjs",
  "tests/helpers/release-upgrade-identity.cjs",
  "tests/helpers/release-upgrade-integration.cjs",
  "tests/helpers/release-upgrade-machine.cjs",
  "tests/helpers/release-upgrade-ownership.cjs",
  "tests/helpers/release-upgrade-saml.cjs",
  "tests/helpers/release-upgrade-sso.cjs",
  "tests/integration/helpers/local-https-server.js",
  "tests/postgres/release-published-upgrade.test.js",
];

function qualificationFingerprint() {
  const hash = createHash("sha256");
  // Include each relative path and normalize checkout line endings so the
  // fingerprint is reproducible across machines and sensitive to a rename.
  for (const file of harnessFiles) {
    const content = fs.readFileSync(path.resolve(__dirname, "..", file), "utf8").replace(/\r\n/g, "\n");
    hash.update(JSON.stringify([file, content]) + "\n");
  }
  return `sha256:${hash.digest("hex")}`;
}

function assertFields(value, fields, message) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value), message);
  assert.deepEqual(Object.keys(value).sort(), [...fields].sort(), message);
}

function verifyEvidence(report, plan = registry, { requireFinal = false } = {}) {
  assert.equal(plan.schemaVersion, 1);
  assert.ok([1, 2, 3, 4, currentSchemaVersion].includes(report?.schemaVersion), "Unknown receipt version");
  const current = report.schemaVersion === currentSchemaVersion;
  const withSaml = report.schemaVersion >= 3;
  assert.ok(!requireFinal || current, "Final upgrade evidence requires a receipt from the current qualification harness");
  const expanded = report.schemaVersion >= 2;
  // Older receipts predate some checks. Validate each against its own scope
  // and keep the current field allowlist closed so receipts stay sanitized.
  if (withSaml) {
    const fields = ["schemaVersion", "status", "paths", "outsideSourceReceipt"];
    if (report.schemaVersion >= 4) fields.push("harnessSha256");
    assertFields(report, fields, "Unexpected final receipt fields");
  }
  if (current) assert.equal(report.harnessSha256, qualificationFingerprint(), "Qualification harness fingerprint differs");
  if (report.schemaVersion === 4) {
    assert.equal(report.harnessSha256, historicalV4Fingerprint, "Historical qualification harness fingerprint differs");
  }
  if (expanded) {
    assert.equal(report.status, "PASS", "Continuity rehearsal did not pass");
    const excluded = withSaml ? plan.outsideSourceReceipt : [legacySamlGap, ...plan.outsideSourceReceipt];
    assert.deepEqual(report.outsideSourceReceipt, excluded, "Unexpected qualification outside the source receipt");
  }
  assert.equal(plan.status, "proposed");
  const expectedIds = plan.paths.map(path => path.id);
  assert.ok(expectedIds.length, "No upgrade qualification paths configured");
  assert.equal(new Set(expectedIds).size, expectedIds.length, "Duplicate path in registry");
  assert.ok(Array.isArray(report.paths) && report.paths.length === 1, "Missing, duplicate or unexpected path evidence");
  for (const actual of report.paths) {
    const expected = plan.paths.find(path => path.id === (current ? actual?.id : historicalPathId));
    assert.ok(expected && actual?.id === expected.id, "Unexpected path evidence");
    if (withSaml) assertFields(actual, [
      "id", "baseline", "candidate", "postgresMajor", "postgresVersion", "postgresImage", "samlIdpImage", "scope", "scenarios",
    ], "Unexpected final path fields");
    assert.deepEqual(actual.baseline, expected.baseline, "Published baseline identity differs");
    assert.deepEqual(actual.candidate, withSaml ? expected.candidate : expected.historicalCandidate, "Candidate source identity differs");
    assert.equal(actual.postgresMajor, expected.postgresMajor, "Unexpected PostgreSQL major");
    assert.match(expected.postgresImage, /^sha256:[a-f0-9]{64}$/, "PostgreSQL image identity required");
    assert.equal(actual.postgresImage, expected.postgresImage, "PostgreSQL image identity differs");
    assert.equal(actual.scope, "core-source-and-logical-restore");
    const scenarios = [...expected.scenarios, ...(expanded ? expected.continuityScenarios : []), ...(withSaml ? expected.samlScenarios : [])];
    if (withSaml) {
      assert.equal(actual.postgresVersion, expected.postgresVersion, "PostgreSQL version differs");
      assert.equal(actual.samlIdpImage, expected.samlIdpImage, "SAML IdP identity differs");
    }
    assert.ok(Array.isArray(actual.scenarios), "Missing scenario evidence");
    assert.deepEqual(actual.scenarios.map(result => result?.id).sort(), scenarios.sort(), "Missing, duplicate or unexpected scenario");
    for (const result of actual.scenarios) {
      if (withSaml) assertFields(result, ["id", "status"], "Unexpected final scenario fields");
      assert.equal(result.status, expanded ? "PASS" : "passed", `Unsuccessful scenario: ${result.id}`);
    }
  }
}

function verifyCompositions(core, cloud, enterprise) {
  const git = (cwd, ...args) => execFileSync("git", args, { cwd, encoding: "utf8", timeout: 10000 }).trim();
  const verified = [];
  for (const [edition, repo] of Object.entries({ cloud, enterprise })) {
    const { candidate, releases } = registry.overlayReleases[edition];
    for (const entry of [...releases, candidate]) {
      const ref = entry.tag ? `refs/tags/${entry.tag}` : entry.commit;
      assert.equal(git(repo, "rev-parse", `${ref}^{commit}`), entry.commit, `Unexpected ${edition} source for ${ref}`);
      const manifest = JSON.parse(git(repo, "show", `${entry.commit}:compatibility.manifest.json`));
      assert.equal(manifest.core.testedCommit, entry.coreCommit, `Unexpected ${edition} tested Core pin for ${ref}`);
      assert.equal(manifest.core.lastSyncedCoreCommit, entry.coreCommit, `Unexpected ${edition} synced Core pin for ${ref}`);
      assert.equal(git(core, "rev-parse", `${entry.coreCommit}^{commit}`), entry.coreCommit);
      verified.push({ edition, ...entry, status: "PASS" });
    }
  }
  return { scope: "overlay-source-composition", verified };
}

if (require.main === module) {
  try {
    const [first, ...args] = process.argv.slice(2);
    if (first === "--check-compositions") {
      assert.equal(args.length, 3, "Supply local Core, Cloud and Enterprise repository paths");
      console.log(JSON.stringify(verifyCompositions(...args), null, 2));
    } else {
      const requireFinal = first === "--require-final";
      assert.equal(args.length, requireFinal ? 1 : 0, "Supply one upgrade qualification receipt");
      const report = JSON.parse(fs.readFileSync(requireFinal ? args[0] : first, "utf8"));
      verifyEvidence(report, registry, { requireFinal });
      const scope = report.schemaVersion === currentSchemaVersion ? "current harness" : "historical scope";
      const [pathEvidence] = report.paths;
      console.log(`Core source upgrade evidence verified (${pathEvidence.id}, ${pathEvidence.candidate.commit}, receipt v${report.schemaVersion}, ${scope})`);
    }
  } catch (error) {
    console.error(`Upgrade evidence rejected: ${error.message.split("\n")[0]}`);
    process.exitCode = 1;
  }
}

module.exports = { currentSchemaVersion, qualificationFingerprint, verifyEvidence };
