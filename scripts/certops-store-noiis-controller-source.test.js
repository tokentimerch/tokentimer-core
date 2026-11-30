const assert = require("node:assert/strict");
const test = require("node:test");

const { verifyControllerSource } = require("../infra/certops-adcs/store-noiis-controller-source.cjs");

const repo = { full_name: "tokentimerch/tokentimer-core" };
const sha = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const ref = "feat/core-021-adcs-observer-candidate";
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

test("refuses checkpoint recovery before reading metadata for an unreviewed controller", async () => {
  for (const source of ["15afd51dcc6386f19635094723c5c1c526823d82", "12f570fdc8fc617c821a422ae0e189f916ba46c2"]) {
    const checkpoint = { ...env, STORE_MEDIA_SOURCE: source };
    const read = () => assert.fail("Checkpoint preparation should not query GitHub");
    await assert.rejects(
      verifyControllerSource(checkpoint, read),
      /Checkpoint recovery requires a reviewed controller for the exact media source/,
    );
    await verifyControllerSource({ ...checkpoint, STORE_RECOVERY_INFRASTRUCTURE: "0" }, read);
  }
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
