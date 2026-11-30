const assert = require("node:assert/strict");

const REPOSITORY = "tokentimerch/tokentimer-core";
const CANDIDATE = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const CANDIDATE_BRANCH = "feat/core-021-adcs-observer-candidate";
const CI_RUN_ID = 46278667099;
const UNREVIEWED_CHECKPOINT_CANDIDATES = new Set([
  "15afd51dcc6386f19635094723c5c1c526823d82",
  "12f570fdc8fc617c821a422ae0e189f916ba46c2",
]);

function rejectUnreviewedCheckpointRecovery(mediaSource, recoveryInfrastructure) {
  assert.ok(
    !recoveryInfrastructure || !UNREVIEWED_CHECKPOINT_CANDIDATES.has(mediaSource),
    "Checkpoint recovery requires a reviewed controller for the exact media source",
  );
}

async function verifyControllerSource(env, read) {
  rejectUnreviewedCheckpointRecovery(env.STORE_MEDIA_SOURCE, env.STORE_RECOVERY_INFRASTRUCTURE === "1");
  if (env.STORE_MEDIA_SOURCE !== CANDIDATE) return;
  assert.match(env.GITHUB_SHA, /^[a-f0-9]{40}$/, "Invalid protected workflow SHA");
  assert.equal(env.STORE_EXPECTED_SHA, env.GITHUB_SHA, "Protected workflow SHA is not the reviewed commit");
  assert.equal(env.STORE_RECOVERY_INFRASTRUCTURE, "1", "Exact candidate needs the recovery controller");

  const [pull, commit, run] = await Promise.all([
    read("/pulls/873"),
    read(`/commits/${CANDIDATE}`),
    read(`/actions/runs/${CI_RUN_ID}`),
  ]);

  assert.equal(pull.state, "open", "The reviewed candidate pull request must still be open");
  assert.equal(pull.base?.repo?.full_name, REPOSITORY, "Unexpected pull request base repository");
  assert.equal(pull.base?.ref, "main", "Unexpected pull request base branch");
  assert.equal(pull.head?.repo?.full_name, REPOSITORY, "Unexpected candidate repository");
  assert.equal(pull.head?.ref, CANDIDATE_BRANCH, "Unexpected candidate branch");
  assert.equal(pull.head?.sha, CANDIDATE, "The reviewed candidate head changed");

  assert.equal(commit.sha, CANDIDATE, "Unexpected candidate commit");
  assert.equal(commit.commit?.verification?.verified, true, "Candidate commit signature was not verified");

  assert.equal(run.id, CI_RUN_ID, "Unexpected candidate CI run");
  assert.equal(run.run_attempt, 1, "Unexpected candidate CI attempt");
  assert.equal(run.repository?.full_name, REPOSITORY, "Unexpected CI repository");
  assert.equal(run.head_repository?.full_name, REPOSITORY, "Unexpected CI head repository");
  assert.equal(run.head_branch, CANDIDATE_BRANCH, "Unexpected CI branch");
  assert.equal(run.head_sha, CANDIDATE, "CI ran against a different candidate");
  assert.equal(run.path, ".github/workflows/ci.yml", "Unexpected candidate CI workflow");
  assert.equal(run.status, "completed", "Candidate CI is incomplete");
  assert.equal(run.conclusion, "success", "Candidate CI did not pass");
}

async function main(env = process.env) {
  await verifyControllerSource(env, async (route) => {
    const response = await fetch(`https://api.github.com/repos/${REPOSITORY}${route}`, {
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    assert.ok(response.ok, `Could not verify candidate metadata (${response.status})`);
    return response.json();
  });
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { verifyControllerSource, rejectUnreviewedCheckpointRecovery, main };
