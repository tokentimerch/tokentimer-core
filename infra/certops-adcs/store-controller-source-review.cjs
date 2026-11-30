"use strict";

const assert = require("node:assert/strict");

const REPOSITORY = "tokentimerch/tokentimer-core";
const REF = "refs/heads/main";
const WORKFLOW = ".github/workflows/certops-adcs-store-controller-review.yml";
const SHA = /^[0-9a-f]{40}$/;
const CANDIDATE = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const CANDIDATE_BRANCH = "feat/core-store-qualification-checkpoints";
const BASE_COMMIT = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const BASE_BRANCH = "feat/core-021-adcs-observer-candidate";
const SOURCE_TREE = "4ad004491323f275876e55001c86d47aa20fcd31";
const APPS_TREE = "f1168e8f944be44fc5d8a95a47f983f31609689d";
const API_TREE = "c998cf11a7f3a520a77808e9b87f820c338410b2";
const PACKAGES_TREE = "493a77a828c2d14f38f15a764f8dd5437a7e1e04";
const CI_RUN = 46410195366;
const IMAGE_JOB = 141825954729;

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

function verifyImageBuild(result) {
  assert.ok(Array.isArray(result.jobs) && result.jobs.length === result.total_count, "Incomplete CI jobs");
  const jobs = result.jobs.filter(job => job.name === "Docker Build & Security Scan");
  assert.equal(jobs.length, 1, "Expected one exact image build and scan job");
  const [job] = jobs;
  assert.equal(job.id, IMAGE_JOB);
  assert.equal(job.run_id, CI_RUN);
  assert.equal(job.run_attempt, 1);
  assert.equal(job.head_sha, CANDIDATE);
  assert.equal(job.status, "completed");
  assert.equal(job.conclusion, "success", "Controller image job did not pass");
  for (const name of ["Build API image", "Scan API image with Grype"]) {
    const steps = job.steps?.filter(step => step.name === name);
    assert.equal(steps?.length, 1, `Missing or ambiguous CI step ${name}`);
    assert.equal(steps[0].status, "completed");
    assert.equal(steps[0].conclusion, "success", `CI step did not pass: ${name}`);
  }
}

async function reviewControllerSource(env, read) {
  const workflowSha = reviewContext(env);
  const [pull, commit, workflowCommit, run, jobs, root, apps] = await Promise.all([
    read("/pulls/882", "candidate pull request"),
    read(`/commits/${CANDIDATE}`, "candidate commit"),
    read(`/commits/${workflowSha}`, "workflow commit"),
    read(`/actions/runs/${CI_RUN}`, "CI run"),
    read(`/actions/runs/${CI_RUN}/attempts/1/jobs?per_page=100`, "CI attempt jobs"),
    read(`/git/trees/${SOURCE_TREE}`, "candidate root tree"),
    read(`/git/trees/${APPS_TREE}`, "candidate apps tree"),
  ]);

  assert.equal(pull.number, 882);
  assert.equal(pull.state, "open", "Candidate review is closed");
  assert.equal(pull.base?.repo?.full_name, REPOSITORY);
  assert.equal(pull.base?.ref, BASE_BRANCH);
  assert.equal(pull.base?.sha, BASE_COMMIT, "Candidate base changed");
  assert.equal(pull.head?.repo?.full_name, REPOSITORY);
  assert.equal(pull.head?.ref, CANDIDATE_BRANCH);
  assert.equal(pull.head?.sha, CANDIDATE, "Candidate head changed");

  assert.equal(commit.sha, CANDIDATE);
  assert.equal(commit.commit?.verification?.verified, true, "Candidate signature is unverified");
  assert.equal(commit.commit?.tree?.sha, SOURCE_TREE, "Candidate root tree changed");
  assert.equal(workflowCommit.sha, workflowSha);
  assert.equal(workflowCommit.commit?.verification?.verified, true, "Workflow signature is unverified");

  assert.equal(run.id, CI_RUN);
  assert.equal(run.run_attempt, 1);
  assert.equal(run.repository?.full_name, REPOSITORY);
  assert.equal(run.head_repository?.full_name, REPOSITORY);
  assert.equal(run.head_branch, CANDIDATE_BRANCH);
  assert.equal(run.head_sha, CANDIDATE, "CI source changed");
  assert.equal(run.path, ".github/workflows/ci.yml");
  assert.equal(run.event, "workflow_dispatch");
  assert.equal(run.status, "completed");
  assert.equal(run.conclusion, "success", "Candidate CI did not pass");
  verifyImageBuild(jobs);
  verifyTree(root, SOURCE_TREE, { apps: APPS_TREE, packages: PACKAGES_TREE });
  verifyTree(apps, APPS_TREE, { api: API_TREE });

  return {
    scope: "store-controller-source-review",
    workflowCommit: workflowSha,
    sourceCommit: CANDIDATE,
    sourceTree: SOURCE_TREE,
    apiTree: API_TREE,
    packagesTree: PACKAGES_TREE,
    ciRun: CI_RUN,
    ciAttempt: 1,
    imageBuildJob: IMAGE_JOB,
    controllerRuntimeVerified: false,
    deploymentApproved: false,
    nativeQualification: "not-run",
  };
}

async function main(env = process.env) {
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
  });
}

if (require.main === module) {
  main().then(review => console.log(JSON.stringify(review))).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { main, reviewControllerSource };
