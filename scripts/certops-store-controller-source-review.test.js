"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { join } = require("node:path");
const test = require("node:test");

const { validateWorkflow } = require("./certops-workflow-security");
const { main, reviewControllerSource } = require("../infra/certops-adcs/store-controller-source-review.cjs");

const workflow = "certops-adcs-store-controller-review.yml";
const workflowSha = "a".repeat(40);
const source = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const sourceTree = "4ad004491323f275876e55001c86d47aa20fcd31";
const appsTree = "f1168e8f944be44fc5d8a95a47f983f31609689d";
const apiTree = "c998cf11a7f3a520a77808e9b87f820c338410b2";
const packagesTree = "493a77a828c2d14f38f15a764f8dd5437a7e1e04";
const candidateBase = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const baseBranch = "feat/core-021-adcs-observer-candidate";
const branch = "feat/core-store-qualification-checkpoints";
const repo = { full_name: "tokentimerch/tokentimer-core" };
const env = {
  GITHUB_ACTIONS: "true",
  GITHUB_REPOSITORY: repo.full_name,
  GITHUB_REF: "refs/heads/main",
  GITHUB_EVENT_NAME: "workflow_dispatch",
  GITHUB_SHA: workflowSha,
  GITHUB_WORKFLOW_SHA: workflowSha,
  GITHUB_WORKFLOW_REF: `${repo.full_name}/.github/workflows/${workflow}@refs/heads/main`,
  STORE_REVIEWED_WORKFLOW_SHA: workflowSha,
};
const hostedEnv = { ...env, STORE_CONTROLLER_REVIEW_TOKEN: "ephemeral-job-fixture" };
const runId = 46410195366;
const jobId = 141825954729;
const ciRoute = `/actions/runs/${runId}`;
const jobsRoute = `${ciRoute}/attempts/1/jobs?per_page=100`;

function records() {
  return {
    "/pulls/882": {
      number: 882, state: "open",
      base: { repo, ref: baseBranch, sha: candidateBase },
      head: { repo, ref: branch, sha: source },
    },
    [`/commits/${source}`]: {
      sha: source, commit: { tree: { sha: sourceTree }, verification: { verified: true } },
    },
    [`/commits/${workflowSha}`]: {
      sha: workflowSha, commit: { verification: { verified: true } },
    },
    [ciRoute]: {
      id: runId, run_attempt: 1, path: ".github/workflows/ci.yml", event: "workflow_dispatch",
      head_branch: branch, head_sha: source, status: "completed", conclusion: "success",
      repository: repo, head_repository: repo,
    },
    [jobsRoute]: {
      total_count: 1,
      jobs: [{
        name: "Docker Build & Security Scan", id: jobId, run_id: runId, run_attempt: 1,
        head_sha: source, status: "completed", conclusion: "success",
        steps: ["Build API image", "Scan API image with Grype"].map(name => ({
          name, status: "completed", conclusion: "success",
        })),
      }],
    },
    [`/git/trees/${sourceTree}`]: {
      sha: sourceTree, truncated: false,
      tree: [
        { path: "apps", type: "tree", sha: appsTree },
        { path: "packages", type: "tree", sha: packagesTree },
      ],
    },
    [`/git/trees/${appsTree}`]: {
      sha: appsTree, truncated: false,
      tree: [{ path: "api", type: "tree", sha: apiTree }],
    },
  };
}

test("review stays protected and limits dispatch to the historical review or repository-selected calibration source", () => {
  const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
  const config = yaml.load(readFileSync(join(__dirname, "../.github/workflows", workflow), "utf8"));
  assert.deepEqual(validateWorkflow(config, workflow), []);
  assert.deepEqual(Object.keys(config).sort(), ["jobs", "name", "on", "permissions"]);
  assert.deepEqual(Object.keys(config.on), ["workflow_dispatch"]);
  const inputs = config.on.workflow_dispatch.inputs;
  assert.deepEqual(Object.keys(inputs), ["reviewed_workflow_sha", "review_scope"]);
  assert.equal(inputs.reviewed_workflow_sha.required, true);
  assert.equal(inputs.reviewed_workflow_sha.type, "string");
  assert.equal(inputs.reviewed_workflow_sha.default, undefined);
  assert.equal(inputs.review_scope.type, "choice");
  assert.equal(inputs.review_scope.default, "legacy");
  assert.deepEqual(inputs.review_scope.options, ["legacy", "calibration-source"]);
  assert.deepEqual(config.permissions, { actions: "read", contents: "read" });
  assert.deepEqual(config.jobs, {
    review: {
      if: "github.ref == 'refs/heads/main'",
      "runs-on": "ubuntu-24.04",
      environment: { name: "certops-adcs-lab", deployment: false },
      "timeout-minutes": 5,
      steps: [
        { uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", with: { "persist-credentials": false } },
        { uses: "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1", with: { "node-version": "24.22.3" } },
        {
          name: "Verify exact controller source and CI",
          id: "source",
          env: {
            STORE_REVIEWED_WORKFLOW_SHA: "${{ inputs.reviewed_workflow_sha }}",
            STORE_CONTROLLER_REVIEW_TOKEN: "${{ github.token }}",
            STORE_CONTROLLER_REVIEW_SCOPE: "${{ inputs.review_scope }}",
          },
          shell: "bash",
          run: [
            'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"',
            'case "$STORE_CONTROLLER_REVIEW_SCOPE" in',
            "  legacy)",
            "    node infra/certops-adcs/store-controller-source-review.cjs",
            "    ;;",
            "  calibration-source)",
            '    proof="$RUNNER_TEMP/store-controller-calibration-source-review.json"',
            '    node infra/certops-adcs/store-controller-source-review.cjs --calibration-source > "$proof"',
            `    source="$(jq -er '.sourceCommit | select(test("^[a-f0-9]{40}$"))' "$proof")"`,
            "    mkdir -p qualification-results",
            '    mv -- "$proof" qualification-results/store-controller-calibration-source-review.json',
            `    printf 'source-sha=%s\\n' "$source" >> "$GITHUB_OUTPUT"`,
            "    ;;",
            "  *) exit 1 ;;",
            "esac",
            "",
          ].join("\n"),
        },
        {
          name: "Retain the independent calibration source receipt",
          if: "always()",
          uses: "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
          with: {
            name: "certops-store-controller-calibration-source-${{ steps.source.outputs.source-sha }}-attempt-${{ github.run_attempt }}",
            path: "qualification-results/store-controller-calibration-source-review.json",
            "if-no-files-found": "ignore",
          },
        }
      ],
    },
  });
});

test("reviews the exact signed controller trees and image CI through fixed authenticated reads", async t => {
  const data = records();
  const calls = [];
  const prefix = `https://api.github.com/repos/${repo.full_name}`;
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.ok(url.startsWith(prefix + "/"));
    const route = url.slice(prefix.length);
    assert.ok(Object.hasOwn(data, route));
    assert.equal(options.redirect, "error");
    assert.equal(options.method, "GET");
    assert.deepEqual(Object.keys(options.headers).sort(), ["Accept", "Authorization", "X-GitHub-Api-Version"]);
    assert.equal(options.headers.Authorization, "Bearer ephemeral-job-fixture");
    calls.push(route);
    return { ok: true, json: async () => data[route] };
  });
  const review = await main({ ...hostedEnv, GH_TOKEN: "unused" });
  assert.deepEqual(calls.sort(), Object.keys(data).sort());
  assert.deepEqual(review, {
    scope: "store-controller-source-review", workflowCommit: workflowSha,
    sourceCommit: source, sourceTree, apiTree, packagesTree,
    ciRun: runId, ciAttempt: 1, imageBuildJob: jobId,
    controllerRuntimeVerified: false, deploymentApproved: false, nativeQualification: "not-run",
  });
});

test("requires the job token before making requests", async t => {
  t.mock.method(globalThis, "fetch", () => assert.fail("Unexpected anonymous request"));
  await assert.rejects(main({ ...env, GH_TOKEN: "unrelated" }), /GitHub job token is required/);
});

test("identifies a forbidden endpoint using only numeric rate headers", async t => {
  const data = records();
  const prefix = `https://api.github.com/repos/${repo.full_name}`;
  t.mock.method(globalThis, "fetch", async url => {
    const route = url.slice(prefix.length);
    if (route !== jobsRoute) return { ok: true, json: async () => data[route] };
    return {
      ok: false,
      status: 403,
      headers: new Headers({
        "x-ratelimit-remaining": "0",
        "x-ratelimit-reset": "1796043600",
        "retry-after": "unexpected diagnostic contents",
      }),
      json: async () => assert.fail("Do not read the error body"),
    };
  });
  await assert.rejects(main(hostedEnv), {
    message: "Could not read GitHub CI attempt jobs (HTTP 403, x-ratelimit-remaining=0, x-ratelimit-reset=1796043600)",
  });
});

test("omits untrusted body text from malformed JSON diagnostics", async t => {
  const data = records();
  const prefix = `https://api.github.com/repos/${repo.full_name}`;
  t.mock.method(globalThis, "fetch", async url => {
    const route = url.slice(prefix.length);
    return route === ciRoute
      ? { ok: true, json: async () => { throw new SyntaxError("untrusted response body"); } }
      : { ok: true, json: async () => data[route] };
  });
  await assert.rejects(main(hostedEnv), { message: "Invalid GitHub JSON for CI run" });
});

test("rejects foreign, mutable or unreviewed workflow contexts before reading anything", async () => {
  for (const changed of [
    { GITHUB_ACTIONS: "false" },
    { GITHUB_REPOSITORY: "example/tokentimer-core" },
    { GITHUB_EVENT_NAME: "pull_request" },
    { GITHUB_REF: "refs/heads/topic" },
    { GITHUB_WORKFLOW_REF: "other-workflow" },
    { GITHUB_SHA: "main" },
    { GITHUB_WORKFLOW_SHA: "b".repeat(40) },
    { STORE_REVIEWED_WORKFLOW_SHA: "b".repeat(40) },
  ]) {
    await assert.rejects(reviewControllerSource({ ...env, ...changed }, () => assert.fail("Unexpected network read")), {
      code: "ERR_ASSERTION",
    });
  }
});

test("rejects changed provenance, an incomplete build or a different tree", async () => {
  for (const [change, expected] of [
    [data => { data["/pulls/882"].state = "closed"; }, /Candidate review is closed/],
    [data => { data["/pulls/882"].base.sha = "b".repeat(40); }, /Candidate base changed/],
    [data => { data["/pulls/882"].head.sha = "b".repeat(40); }, /Candidate head changed/],
    [data => { data[`/commits/${source}`].commit.verification.verified = false; }, /Candidate signature/],
    [data => { data[`/commits/${workflowSha}`].commit.verification.verified = false; }, /Workflow signature/],
    [data => { data[ciRoute].head_sha = "b".repeat(40); }, /CI source changed/],
    [data => { data[jobsRoute].total_count = 2; }, /Incomplete CI jobs/],
    [data => { data[jobsRoute].jobs[0].steps[1].conclusion = "skipped"; }, /CI step did not pass/],
    [data => { data[`/git/trees/${sourceTree}`].tree[1].sha = "b".repeat(40); }, /SHA packages/],
    [data => { data[`/git/trees/${appsTree}`].truncated = true; }, /Incomplete controller tree/],
  ]) {
    const fixture = records();
    change(fixture);
    await assert.rejects(reviewControllerSource(env, route => fixture[route]), expected);
  }
});
