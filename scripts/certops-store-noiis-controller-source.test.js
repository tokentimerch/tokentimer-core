const assert = require("node:assert/strict");
const test = require("node:test");

const { verifyControllerSource } = require("../infra/certops-adcs/store-noiis-controller-source.cjs");

const repo = { full_name: "tokentimerch/tokentimer-core" };
const sha = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const ref = "feat/core-021-adcs-observer-candidate";
const checkpoint = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const superseded = "15afd51dcc6386f19635094723c5c1c526823d82";
const checkpointRef = "feat/core-store-qualification-checkpoints";
const workflowSha = "a".repeat(40);
const env = {
  GITHUB_SHA: workflowSha,
  STORE_EXPECTED_SHA: workflowSha,
  STORE_MEDIA_SOURCE: sha,
  STORE_RECOVERY_INFRASTRUCTURE: "1",
};

function metadata() {
  return {
    "/pulls/873": { state: "open", base: { repo, ref: "main" }, head: { repo, ref, sha } },
    [`/commits/${sha}`]: { sha, commit: { verification: { verified: true } } },
    "/actions/runs/46278667099": {
      id: 46278667099,
      run_attempt: 1,
      path: ".github/workflows/ci.yml",
      repository: repo,
      head_repository: repo,
      head_branch: ref,
      head_sha: sha,
      status: "completed",
      conclusion: "success",
    },
  };
}

function checkpointMetadata() {
  return {
    "/pulls/882": { state: "open", base: { repo, ref, sha }, head: { repo, ref: checkpointRef, sha: checkpoint } },
    [`/commits/${checkpoint}`]: { sha: checkpoint, commit: { verification: { verified: true } } },
    "/actions/runs/46410195366": {
      ...metadata()["/actions/runs/46278667099"],
      id: 46410195366, head_branch: checkpointRef, head_sha: checkpoint,
    },
    "/actions/runs/46418113413": {
      id: 46418113413, run_attempt: 1, repository: repo, head_repository: repo, head_branch: "main",
      head_sha: "7fc4edc162a83a1f61eeb0b626a2de92a46a5c31",
      path: ".github/workflows/certops-adcs-store-controller-review.yml", event: "workflow_dispatch",
      status: "completed", conclusion: "success",
    },
  };
}

const measurementEnv = { ...env, STORE_MEDIA_SOURCE: checkpoint, STORE_MEDIA_RECEIPT_SHA: "d".repeat(64) };

test("refuses the superseded checkpoint before reading metadata in either preparation mode", async () => {
  for (const recovery of ["0", "1"]) {
    await assert.rejects(verifyControllerSource({
      ...measurementEnv, STORE_MEDIA_SOURCE: superseded, STORE_RECOVERY_INFRASTRUCTURE: recovery,
    }, () => assert.fail("A rejected source requested metadata")), /Superseded checkpoint source is not admitted/);
  }
});

test("admits measurement provenance for the exact reviewed checkpoint and custody input", async () => {
  const responses = checkpointMetadata();
  const requests = [];
  await verifyControllerSource(measurementEnv, route => {
    requests.push(route);
    return responses[route];
  });
  assert.deepEqual(requests.sort(), Object.keys(responses).sort());
});

test("refuses incomplete measurement inputs before reading metadata", async () => {
  for (const [change, error] of [
    [{ STORE_RECOVERY_INFRASTRUCTURE: "0" }, /needs the recovery controller/],
    [{ STORE_MEDIA_RECEIPT_SHA: undefined }, /media custody digest/],
    [{ STORE_MEDIA_RECEIPT_SHA: "D".repeat(64) }, /media custody digest/],
  ]) {
    await assert.rejects(verifyControllerSource({ ...measurementEnv, ...change },
      () => assert.fail("Unexpected metadata request")), error);
  }
});

test("refuses changed checkpoint ancestry, CI and protected review", async () => {
  for (const [change, error] of [
    [d => { d["/pulls/882"].base.sha = "e".repeat(40); }, /base changed/],
    [d => { d["/pulls/882"].head.sha = sha; }, /head changed/],
    [d => { d[`/commits/${checkpoint}`].commit.verification.verified = false; }, /signature was not verified/],
    [d => { d["/actions/runs/46410195366"].head_sha = sha; }, /different candidate/],
    [d => { d["/actions/runs/46418113413"].head_sha = sha; }, /source review workflow commit/],
    [d => { d["/actions/runs/46418113413"].run_attempt = 2; }, /source review attempt/],
    [d => { d["/actions/runs/46418113413"].conclusion = "failure"; }, /source review did not pass/],
  ]) {
    const responses = checkpointMetadata();
    change(responses);
    await assert.rejects(verifyControllerSource(measurementEnv, route => responses[route]), error);
  }
});

test("admits the verified #873 controller revision and CI attempt", async () => {
  const responses = metadata();
  const read = [];
  await verifyControllerSource(env, async (route) => {
    read.push(route);
    return responses[route];
  });
  assert.deepEqual(read.sort(), Object.keys(responses).sort());
});

test("legacy preparations do not read candidate metadata", async () => {
  await verifyControllerSource(
    { STORE_MEDIA_SOURCE: "a".repeat(40), STORE_RECOVERY_INFRASTRUCTURE: "0" },
    () => assert.fail("A legacy preparation looked up #873"),
  );
});

test("refuses an exact candidate allocation without the recovery controller", async () => {
  await assert.rejects(
    verifyControllerSource({ ...env, STORE_RECOVERY_INFRASTRUCTURE: "0" }, () => assert.fail("Azure preflight was incomplete")),
    /needs the recovery controller/,
  );
});

test("refuses when the protected workflow differs from the reviewed revision", async () => {
  await assert.rejects(
    verifyControllerSource({ ...env, GITHUB_SHA: "b".repeat(40) }, () => assert.fail("The workflow was not reviewed")),
    /not the reviewed commit/,
  );
});

test("refuses a changed PR head, unverified signature or unrelated CI evidence", async () => {
  const mutations = [
    [(data) => { data["/pulls/873"].state = "closed"; }, /must still be open/],
    [(data) => { data["/pulls/873"].head.sha = "b".repeat(40); }, /head changed/],
    [(data) => { data["/pulls/873"].head.repo = { full_name: "example/tokentimer-core" }; }, /candidate repository/],
    [(data) => { data[`/commits/${sha}`].commit.verification.verified = false; }, /signature was not verified/],
    [(data) => { data["/actions/runs/46278667099"].run_attempt = 2; }, /unexpected candidate CI attempt/i],
    [(data) => { data["/actions/runs/46278667099"].head_sha = "b".repeat(40); }, /different candidate/],
    [(data) => { data["/actions/runs/46278667099"].conclusion = "failure"; }, /CI did not pass/],
  ];
  for (const [mutate, expected] of mutations) {
    const responses = metadata();
    mutate(responses);
    await assert.rejects(verifyControllerSource(env, async (route) => responses[route]), expected);
  }
});
