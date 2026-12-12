"use strict";

const assert = require("node:assert/strict");
const policy = require("./store-controller-source-review-pins.json");

const REPOSITORY = "tokentimerch/tokentimer-core";
const REF = "refs/heads/main";
const WORKFLOW = ".github/workflows/certops-adcs-store-controller-review.yml";
const SHA = /^[0-9a-f]{40}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const HISTORICAL_COLLECTOR_SOURCE = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const CALIBRATION_SOURCE_RECEIPT = "store-controller-calibration-source-review.json";
const legacy = {
  sourceCommit: HISTORICAL_COLLECTOR_SOURCE,
  pull: 882, headRef: "feat/core-store-qualification-checkpoints",
  baseCommit: "64cbed03a2b6186f40f5da4373e1b6e1920b8076", baseRef: "feat/core-021-adcs-observer-candidate",
  sourceTree: "4ad004491323f275876e55001c86d47aa20fcd31", appsTree: "f1168e8f944be44fc5d8a95a47f983f31609689d",
  apiTree: "c998cf11a7f3a520a77808e9b87f820c338410b2", packagesTree: "493a77a828c2d14f38f15a764f8dd5437a7e1e04",
  ciRun: 46410195366, imageBuildJob: 141825954729,
};

function calibrationSource(source) {
  if (!Object.hasOwn(policy.calibrationSources, source)) return;
  assert.match(source, SHA);
  assert.notEqual(source, HISTORICAL_COLLECTOR_SOURCE, "Historical source cannot be a calibration candidate");
  const record = policy.calibrationSources[source];
  assert.deepEqual(Object.keys(record).sort(), Object.keys(legacy).filter(key => key !== "sourceCommit").sort());
  for (const field of ["baseCommit", "sourceTree", "appsTree", "apiTree", "packagesTree"]) {
    assert.match(record[field], SHA);
  }
  for (const field of ["pull", "ciRun", "imageBuildJob"]) {
    assert.ok(Number.isSafeInteger(record[field]) && record[field] > 0);
  }
  for (const field of ["baseRef", "headRef"]) assert.match(record[field], /^[A-Za-z0-9][A-Za-z0-9/._-]{0,127}$/);
  return { sourceCommit: source, ...record };
}

function reviewReceipt(source, workflowCommit) {
  return {
    scope: "store-controller-source-review",
    workflowCommit,
    sourceCommit: source.sourceCommit,
    sourceTree: source.sourceTree,
    apiTree: source.apiTree,
    packagesTree: source.packagesTree,
    ciRun: source.ciRun,
    ciAttempt: 1,
    imageBuildJob: source.imageBuildJob,
    controllerRuntimeVerified: false,
    deploymentApproved: false,
    nativeQualification: "not-run",
  };
}

function calibrationSourceReceipt(source, workflowCommit, runId, runAttempt) {
  assert.match(runId, ID);
  assert.match(runAttempt, ID);
  return { ...reviewReceipt(source, workflowCommit), scope: "store-controller-calibration-source-review",
    runId, runAttempt };
}

function reviewContext(env) {
  assert.equal(env.GITHUB_ACTIONS, "true");
  assert.equal(env.GITHUB_REPOSITORY, REPOSITORY);
  assert.equal(env.GITHUB_EVENT_NAME, "workflow_dispatch");
  assert.equal(env.GITHUB_REF, REF);
  assert.equal(env.GITHUB_WORKFLOW_REF, `${REPOSITORY}/${WORKFLOW}@${REF}`);
  assert.match(env.GITHUB_SHA, SHA, "Invalid reviewed workflow SHA");
  assert.equal(env.GITHUB_WORKFLOW_SHA, env.GITHUB_SHA, "Workflow and checkout SHA differ");
  assert.equal(env.STORE_REVIEWED_WORKFLOW_SHA, env.GITHUB_SHA, "Workflow SHA is not the reviewed commit");
  return env.GITHUB_SHA;
}

function verifyTree(tree, sha, expected) {
  assert.equal(tree.sha, sha, "Unexpected tree identity");
  assert.equal(tree.truncated, false, "Incomplete controller tree");
  assert.ok(Array.isArray(tree.tree), "Missing tree entries");
  for (const [pathname, expectedSha] of Object.entries(expected)) {
    const entries = tree.tree.filter(entry => entry.path === pathname);
    assert.equal(entries.length, 1, `Missing or ambiguous controller tree entry ${pathname}`);
    assert.equal(entries[0].type, "tree", `Unexpected controller tree entry type ${pathname}`);
    assert.equal(entries[0].sha, expectedSha, `Unexpected controller tree entry SHA ${pathname}`);
  }
}

function verifyImageBuild(result, source) {
  assert.ok(Array.isArray(result.jobs) && result.jobs.length === result.total_count, "Incomplete CI jobs");
  const jobs = result.jobs.filter(job => job.name === "Docker Build & Security Scan");
  assert.equal(jobs.length, 1, "Expected one exact image build and scan job");
  const [job] = jobs;
  assert.equal(job.id, source.imageBuildJob);
  assert.equal(job.run_id, source.ciRun);
  assert.equal(job.run_attempt, 1);
  assert.equal(job.head_sha, source.sourceCommit);
  assert.equal(job.status, "completed");
  assert.equal(job.conclusion, "success", "Controller image job did not pass");
  for (const name of ["Build API image", "Scan API image with Grype"]) {
    const steps = job.steps?.filter(step => step.name === name);
    assert.equal(steps?.length, 1, `Missing or ambiguous CI step ${name}`);
    assert.equal(steps[0].status, "completed");
    assert.equal(steps[0].conclusion, "success", `CI step did not pass: ${name}`);
  }
}

async function reviewControllerSource(env, read, mode = "legacy") {
  const workflowSha = reviewContext(env);
  assert.ok(mode === "legacy" || mode === "calibration-source", "Unknown controller source review mode");
  const source = mode === "legacy" ? legacy : calibrationSource(policy.selectedCalibrationSource);
  assert.ok(source, "No controller calibration source is selected in the repository allowlist");
  const { sourceCommit, sourceTree, appsTree, apiTree, packagesTree, ciRun } = source;
  if (mode === "calibration-source") {
    assert.notEqual(workflowSha, sourceCommit, "Controller source and workflow commits must be separately reviewed");
    assert.match(env.GITHUB_RUN_ID, ID);
    assert.equal(env.GITHUB_RUN_ATTEMPT, "1", "Calibration source review requires the original workflow attempt");
  }
  const [pull, commit, workflowCommit, run, jobs, root, apps] = await Promise.all([
    read(`/pulls/${source.pull}`, "candidate pull request"),
    read(`/commits/${sourceCommit}`, "candidate commit"),
    read(`/commits/${workflowSha}`, "workflow commit"),
    read(`/actions/runs/${ciRun}`, "CI run"),
    read(`/actions/runs/${ciRun}/attempts/1/jobs?per_page=100`, "CI attempt jobs"),
    read(`/git/trees/${sourceTree}`, "candidate root tree"),
    read(`/git/trees/${appsTree}`, "candidate apps tree"),
  ]);

  assert.equal(pull.number, source.pull);
  // Historical calibration and legacy reviews stay bound to an open pull request.
  assert.equal(pull.state, "open", "Candidate review is closed");
  assert.equal(pull.base?.repo?.full_name, REPOSITORY);
  assert.equal(pull.base?.ref, source.baseRef);
  assert.equal(pull.base?.sha, source.baseCommit, "Candidate base changed");
  assert.equal(pull.head?.repo?.full_name, REPOSITORY);
  assert.equal(pull.head?.ref, source.headRef);
  assert.equal(pull.head?.sha, sourceCommit, "Candidate head changed");

  assert.equal(commit.sha, sourceCommit);
  assert.equal(commit.commit?.verification?.verified, true, "Candidate signature is unverified");
  assert.equal(commit.commit?.tree?.sha, sourceTree, "Candidate root tree changed");
  assert.equal(workflowCommit.sha, workflowSha);
  assert.equal(workflowCommit.commit?.verification?.verified, true, "Workflow signature is unverified");

  assert.equal(run.id, ciRun);
  assert.equal(run.run_attempt, 1);
  assert.equal(run.repository?.full_name, REPOSITORY);
  assert.equal(run.head_repository?.full_name, REPOSITORY);
  assert.equal(run.head_branch, source.headRef);
  assert.equal(run.head_sha, sourceCommit, "CI source changed");
  assert.equal(run.path, ".github/workflows/ci.yml");
  assert.equal(run.event, "workflow_dispatch");
  assert.equal(run.status, "completed");
  assert.equal(run.conclusion, "success", "Candidate CI did not pass");
  verifyImageBuild(jobs, source);
  verifyTree(root, sourceTree, { apps: appsTree, packages: packagesTree });
  verifyTree(apps, appsTree, { api: apiTree });

  return mode === "legacy" ? reviewReceipt(source, workflowSha)
    : calibrationSourceReceipt(source, workflowSha, env.GITHUB_RUN_ID, env.GITHUB_RUN_ATTEMPT);
}

async function main(env = process.env, mode = "legacy") {
  const token = env.STORE_CONTROLLER_REVIEW_TOKEN;
  assert.ok(typeof token === "string" && /^\S+$/.test(token), "GitHub job token is required for controller source review");
  return reviewControllerSource(env, async (route, label) => {
    let response;
    try {
      response = await fetch(`https://api.github.com/repos/${REPOSITORY}${route}`, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(30_000),
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${token}`,
          "X-GitHub-Api-Version": "2022-11-28",
        },
      });
    } catch {
      throw new Error(`Could not connect to GitHub for ${label}`);
    }
    if (!response.ok) {
      const details = [`HTTP ${response.status}`];
      for (const name of ["x-ratelimit-remaining", "x-ratelimit-reset", "retry-after"]) {
        const value = response.headers.get(name);
        if (/^\d{1,12}$/.test(value)) details.push(`${name}=${value}`);
      }
      throw new Error(`Could not read GitHub ${label} (${details.join(", ")})`);
    }
    try {
      return await response.json();
    } catch {
      throw new Error(`Invalid GitHub JSON for ${label}`);
    }
  }, mode);
}

if (require.main === module) {
  const args = process.argv.slice(2);
  assert.ok(args.length === 0 || (args.length === 1 && args[0] === "--calibration-source"), "Unknown source review command");
  main(process.env, args.length ? "calibration-source" : "legacy").then(review => console.log(JSON.stringify(review))).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { main, reviewControllerSource, calibrationSource, calibrationSourceReceipt,
  HISTORICAL_COLLECTOR_SOURCE, CALIBRATION_SOURCE_RECEIPT };
