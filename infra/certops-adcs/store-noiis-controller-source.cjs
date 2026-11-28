const assert = require("node:assert/strict");

const REPOSITORY = "tokentimerch/tokentimer-core";
const CANDIDATE = "0aa415ad05e26243baebe2b12023d47c2d0dddcb";
const CANDIDATE_BRANCH = "feat/core-021-product-combined";
const CI_RUN_ID = 46171374777;

async function verifyControllerSource(env, read) {
  if (env.STORE_MEDIA_SOURCE !== CANDIDATE) return;
  assert.match(env.GITHUB_SHA, /^[a-f0-9]{40}$/, "Invalid protected workflow SHA");
  assert.equal(env.STORE_EXPECTED_SHA, env.GITHUB_SHA, "Protected workflow SHA is not the reviewed commit");
  assert.equal(env.STORE_RECOVERY_INFRASTRUCTURE, "1", "Exact candidate needs the recovery controller");

  const [pull, commit, run] = await Promise.all([
    read("/pulls/859"),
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
        Authorization: `Bearer ${env.GH_TOKEN}`,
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

module.exports = { verifyControllerSource };
