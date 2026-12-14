"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { appendFileSync, readFileSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { releaseVersion } = require("./check-release-provenance.cjs");

const coreRepository = "tokentimerch/tokentimer-core";
const stableTag = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const commitPattern = /^[a-f0-9]{40}$/;
const receiptName = "core-upgrade-baseline";
const acceptanceJob = "Published Upgrade and Signed Protocol Acceptance";
const persistStep = "Save the Core upgrade baseline";

function compareVersions(left, right) {
  for (let index = 0; index < left.length; index++) {
    if (left[index] < right[index]) return -1;
    if (left[index] > right[index]) return 1;
  }
  return 0;
}

function selectBaseline(releases, { version, source, startedAt }, resolveCommit) {
  const candidate = releaseVersion(`refs/tags/v${version}`);
  const cutoff = Date.parse(startedAt);
  assert.ok(candidate && commitPattern.test(source) && Number.isFinite(cutoff), "Invalid CI upgrade candidate or run start time.");
  const target = stableTag.exec(`v${version.split("-")[0]}`).slice(1).map(BigInt);
  const eligible = [];
  for (const release of releases) {
    const tag = stableTag.exec(release.tag_name);
    const published = Date.parse(release.published_at);
    if (!tag || release.draft !== false || release.prerelease !== false || !Number.isFinite(published) || published > cutoff) continue;
    const parts = tag.slice(1).map(BigInt);
    const comparison = compareVersions(parts, target);
    if (comparison > 0 || (comparison === 0 && candidate.prerelease)) continue;
    eligible.push({ tag: release.tag_name, parts });
  }
  eligible.sort((left, right) => compareVersions(right.parts, left.parts));
  for (const { tag } of eligible) {
    const commit = resolveCommit(tag);
    assert.match(commit, commitPattern, `Invalid published commit for ${tag}.`);
    if (commit !== source) return { tag, commit };
  }
  throw new Error(`No earlier published Core release for ${version} at the start of this CI run.`);
}

function findReceiptArtifact(api, runPath) {
  const { artifacts } = api(`${runPath}/artifacts?name=${receiptName}&per_page=2`);
  assert.ok(Array.isArray(artifacts), "Invalid upgrade baseline artifact list.");
  if (artifacts.length) {
    const [artifact] = artifacts;
    assert.ok(artifacts.length === 1 && artifact.name === receiptName && artifact.expired === false &&
      Number.isSafeInteger(artifact.id) && artifact.id > 0 && /^sha256:[a-f0-9]{64}$/.test(artifact.digest),
    "The saved Core upgrade baseline artifact is ambiguous, invalid or expired. Check the original run before validating a new candidate.");
    return artifact.id;
  }

  // An attempt cancelled before persisting its baseline had no migration evidence to reuse.
  const pages = api(`${runPath}/jobs?filter=all&per_page=100`, "--paginate", "--slurp");
  const baselineSaved = pages.some(({ jobs }) => jobs.some(job => job.name === acceptanceJob &&
    job.steps?.some(step => step.name === persistStep && step.conclusion === "success")));
  assert.ok(!baselineSaved, "The saved Core upgrade baseline is missing. Check the original run's artifacts or validate a new candidate.");
  return "";
}

function restoreBaseline(receipt, { runId, source }, resolveCommit) {
  assert.ok(receipt?.runId === runId && receipt.source === source && stableTag.test(receipt.tag) &&
    commitPattern.test(receipt.commit) && receipt.commit !== source, "The saved Core upgrade baseline belongs to a different run or candidate, or is invalid.");
  assert.equal(resolveCommit(receipt.tag), receipt.commit, `Published tag ${receipt.tag} no longer matches the saved baseline commit.`);
  return { tag: receipt.tag, commit: receipt.commit };
}

function main(env, operation) {
  const { GITHUB_REPOSITORY: repository, GITHUB_RUN_ID: runId, GITHUB_SHA: source, GITHUB_OUTPUT: output } = env;
  assert.ok(/^[\w.-]+\/[\w.-]+$/.test(repository) && /^[1-9]\d*$/.test(runId) && output, "GitHub Actions run identity is required.");
  const gh = (...args) => execFileSync("gh", ["api", ...args], { encoding: "utf8", timeout: 60_000, maxBuffer: 16 * 1024 * 1024 }).trim();
  const api = (...args) => JSON.parse(gh(...args));
  const runPath = `repos/${repository}/actions/runs/${runId}`;
  if (operation === "--find-receipt") {
    appendFileSync(output, `artifact-id=${findReceiptArtifact(api, runPath)}\n`);
    return;
  }

  const resolveCommit = (tag) => {
    const ref = `refs/tags/${tag}`;
    const remote = gh(`repos/${coreRepository}/commits/${encodeURIComponent(ref)}`, "--jq", ".sha");
    const local = execFileSync("git", ["rev-parse", "--verify", `${ref}^{commit}`], { encoding: "utf8" }).trim();
    assert.equal(local, remote, `Local tag ${tag} must match the published Core commit.`);
    return remote;
  };
  const file = join(env.RUNNER_TEMP, `${receiptName}.json`);
  let baseline;
  if (env.TT_RELEASE_UPGRADE_RECEIPT_ID) {
    baseline = restoreBaseline(JSON.parse(readFileSync(file, "utf8")), { runId, source }, resolveCommit);
  } else {
    const { version } = require("../package.json");
    const startedAt = gh(runPath, "--jq", ".created_at");
    const releases = api(`repos/${coreRepository}/releases?per_page=100`, "--paginate", "--slurp").flat();
    baseline = selectBaseline(releases, { version, source, startedAt }, resolveCommit);
    writeFileSync(file, JSON.stringify({ runId, source, ...baseline }) + "\n", { flag: "wx" });
  }
  const { tag, commit } = baseline;
  appendFileSync(output, `tag=${tag}\ncommit=${commit}\n`);
  console.log(`Core upgrade baseline ${tag} (${commit}) → ${source}.`);
}

if (require.main === module) {
  try {
    main(process.env, process.argv[2]);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { selectBaseline, findReceiptArtifact, restoreBaseline };
