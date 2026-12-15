"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const registry = require("../tests/fixtures/release-upgrade-phase-a.json");

const legacySamlGap = { id: "saml-login-continuity", status: "NOT RUN", reason: "requires-a-separate-signed-saml-browser-rehearsal" };

function assertFields(value, fields, message) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value), message);
  assert.deepEqual(Object.keys(value).sort(), [...fields].sort(), message);
}

function verifyEvidence(report, plan = registry, { requireFinal = false } = {}) {
  assert.equal(plan.schemaVersion, 1);
  assert.ok([1, 2, 3].includes(report?.schemaVersion), "Unknown receipt version");
  const final = report.schemaVersion === 3;
  assert.ok(!requireFinal || final, "Final Phase A requires a SAML continuity receipt");
  const expanded = report.schemaVersion >= 2;
  if (final) assertFields(report, ["schemaVersion", "status", "paths", "outsideSourceReceipt"], "Unexpected final receipt fields");
  if (expanded) {
    assert.equal(report.status, "PASS", "Continuity rehearsal did not pass");
    const excluded = final ? plan.outsideSourceReceipt : [legacySamlGap, ...plan.outsideSourceReceipt];
    assert.deepEqual(report.outsideSourceReceipt, excluded, "Unexpected qualification outside the source receipt");
  }
  assert.equal(plan.status, "proposed");
  const expectedIds = plan.paths.map(path => path.id);
  assert.ok(expectedIds.length, "No Phase A paths configured");
  assert.equal(new Set(expectedIds).size, expectedIds.length, "Duplicate path in registry");
  assert.ok(Array.isArray(report.paths), "Missing path evidence");
  assert.deepEqual(report.paths.map(path => path?.id).sort(), expectedIds.sort(), "Missing, duplicate or unexpected path evidence");
  for (const expected of plan.paths) {
    const actual = report.paths.find(path => path.id === expected.id);
    if (final) assertFields(actual, [
      "id", "baseline", "candidate", "postgresMajor", "postgresVersion", "postgresImage", "samlIdpImage", "scope", "scenarios",
    ], "Unexpected final path fields");
    assert.deepEqual(actual.baseline, expected.baseline, "Published baseline identity differs");
    assert.deepEqual(actual.candidate, final ? expected.candidate : expected.historicalCandidate, "Candidate source identity differs");
    assert.equal(actual.postgresMajor, expected.postgresMajor, "Unexpected PostgreSQL major");
    assert.match(expected.postgresImage, /^sha256:[a-f0-9]{64}$/, "PostgreSQL image identity required");
    assert.equal(actual.postgresImage, expected.postgresImage, "PostgreSQL image identity differs");
    assert.equal(actual.scope, "core-source-and-logical-restore");
    const scenarios = [...expected.scenarios, ...(expanded ? expected.continuityScenarios : []), ...(final ? expected.samlScenarios : [])];
    if (final) {
      assert.equal(actual.postgresVersion, expected.postgresVersion, "PostgreSQL version differs");
      assert.equal(actual.samlIdpImage, expected.samlIdpImage, "SAML IdP identity differs");
    }
    assert.ok(Array.isArray(actual.scenarios), "Missing scenario evidence");
    assert.deepEqual(actual.scenarios.map(result => result?.id).sort(), scenarios.sort(), "Missing, duplicate or unexpected scenario");
    for (const result of actual.scenarios) {
      if (final) assertFields(result, ["id", "status"], "Unexpected final scenario fields");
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
      assert.equal(args.length, requireFinal ? 1 : 0, "Supply one Phase A report file");
      const report = JSON.parse(fs.readFileSync(requireFinal ? args[0] : first, "utf8"));
      verifyEvidence(report, registry, { requireFinal });
      console.log(`Core Phase A source evidence verified (receipt v${report.schemaVersion})`);
    }
  } catch (error) {
    console.error(`Phase A evidence rejected: ${error.message.split("\n")[0]}`);
    process.exitCode = 1;
  }
}

module.exports = { verifyEvidence };
