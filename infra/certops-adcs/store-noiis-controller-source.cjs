const assert = require("node:assert/strict");
const pins = require("./store-noiis-controller-pins.json");

const REPOSITORY = "tokentimerch/tokentimer-core";

function controllerPin(source) {
  const pin = Object.hasOwn(pins, source) ? pins[source] : undefined;
  assert.ok(!pin?.preparationRejected, "Superseded checkpoint source is not admitted for Store preparation");
  return pin;
}

async function verifyControllerSource(env, read) {
  const source = env.STORE_MEDIA_SOURCE;
  const pin = controllerPin(source);
  if (!pin) return;
  assert.match(env.GITHUB_SHA, /^[a-f0-9]{40}$/, "Invalid protected workflow SHA");
  assert.equal(env.STORE_EXPECTED_SHA, env.GITHUB_SHA, "Protected workflow SHA is not the reviewed commit");
  assert.equal(env.STORE_RECOVERY_INFRASTRUCTURE, "1", "Exact candidate needs the recovery controller");
  if (pin.preparationOnly) {
    assert.match(env.STORE_MEDIA_RECEIPT_SHA ?? "", /^[a-f0-9]{64}$/, "Exact measurement needs the media custody digest");
  }

  const [pull, commit, run] = await Promise.all([
    read(`/pulls/${pin.pull}`),
    read(`/commits/${source}`),
    read(`/actions/runs/${pin.ciRun}`),
  ]);

  assert.equal(pull.state, "open", "The reviewed candidate pull request must still be open");
  assert.equal(pull.base?.repo?.full_name, REPOSITORY, "Unexpected pull request base repository");
  assert.equal(pull.base?.ref, pin.baseRef, "Unexpected pull request base branch");
  if (pin.baseCommit) assert.equal(pull.base?.sha, pin.baseCommit, "The reviewed candidate base changed");
  assert.equal(pull.head?.repo?.full_name, REPOSITORY, "Unexpected candidate repository");
  assert.equal(pull.head?.ref, pin.headRef, "Unexpected candidate branch");
  assert.equal(pull.head?.sha, source, "The reviewed candidate head changed");

  assert.equal(commit.sha, source, "Unexpected candidate commit");
  assert.equal(commit.commit?.verification?.verified, true, "Candidate commit signature was not verified");

  assert.equal(run.id, pin.ciRun, "Unexpected candidate CI run");
  assert.equal(run.run_attempt, 1, "Unexpected candidate CI attempt");
  assert.equal(run.repository?.full_name, REPOSITORY, "Unexpected CI repository");
  assert.equal(run.head_repository?.full_name, REPOSITORY, "Unexpected CI head repository");
  assert.equal(run.head_branch, pin.headRef, "Unexpected CI branch");
  assert.equal(run.head_sha, source, "CI ran against a different candidate");
  assert.equal(run.path, ".github/workflows/ci.yml", "Unexpected candidate CI workflow");
  assert.equal(run.status, "completed", "Candidate CI is incomplete");
  assert.equal(run.conclusion, "success", "Candidate CI did not pass");

  if (pin.sourceReview) {
    const review = await read(`/actions/runs/${pin.sourceReview.run}`);
    assert.equal(review.id, pin.sourceReview.run, "Unexpected controller source review");
    assert.equal(review.run_attempt, 1, "Unexpected source review attempt");
    assert.equal(review.repository?.full_name, REPOSITORY, "Unexpected source review repository");
    assert.equal(review.head_repository?.full_name, REPOSITORY, "Unexpected source review head repository");
    assert.equal(review.head_sha, pin.sourceReview.workflowCommit, "Unexpected source review workflow commit");
    assert.equal(review.head_branch, "main", "Source review requires trusted main");
    assert.equal(review.path, ".github/workflows/certops-adcs-store-controller-review.yml", "Unexpected source review workflow");
    assert.equal(review.event, "workflow_dispatch", "Source review requires a protected dispatch");
    assert.equal(review.status, "completed", "Controller source review is incomplete");
    assert.equal(review.conclusion, "success", "Controller source review did not pass");
  }
}

async function main(env = process.env) {
  await verifyControllerSource(env, async (route) => {
    const token = env.GH_TOKEN;
    assert.ok(typeof token === "string" && /^\S+$/.test(token), "GitHub job token is required for controller admission");
    const response = await fetch(`https://api.github.com/repos/${REPOSITORY}${route}`, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    assert.ok(response.ok, `Could not verify candidate metadata at ${route} (HTTP ${response.status})`);
    return response.json();
  });
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { controllerPin, verifyControllerSource, main };
