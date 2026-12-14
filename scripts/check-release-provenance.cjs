"use strict";

const { execFileSync } = require("node:child_process");
const { appendFileSync } = require("node:fs");

const releaseBranch = "main";
const ciWorkflow = ".github/workflows/ci.yml";
const commitPattern = /^[a-f0-9]{40}$/;
const versionRefPattern = /^refs\/tags\/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?<prerelease>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?$/;

function releaseVersion(ref) {
  // The images use the version without "v" as a registry tag (128 characters).
  if (typeof ref !== "string" || ref.length > "refs/tags/v".length + 128) return null;
  const version = versionRefPattern.exec(ref);
  if (!version || version.groups.prerelease?.split(".").some(part => /^0[0-9]+$/.test(part))) {
    return null;
  }
  return { prerelease: Boolean(version.groups.prerelease) };
}

function releaseRepository(repo) {
  if (!/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i.test(repo)) {
    throw new Error("Unable to resolve the release repository.");
  }
  return repo;
}

function runCommand(command, args, errorMessage) {
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 60_000,
    }).trim();
  } catch {
    throw new Error(errorMessage);
  }
}

function releaseCommit({ GITHUB_EVENT_NAME: event, GITHUB_REF: ref, GITHUB_SHA: sha },
  git = (args, errorMessage) => runCommand("git", args, errorMessage)) {
  if (event !== "push" || !releaseVersion(ref) || !commitPattern.test(sha)) {
    throw new Error("Release provenance requires a version tag push and its original commit SHA.");
  }
  const originalCommit = git(["rev-parse", "--verify", `${sha}^{commit}`],
    "Unable to resolve the original release event to a commit.");
  const checkedOut = git(["rev-parse", "--verify", "HEAD^{commit}"],
    "Unable to resolve the checked-out release commit.");
  const tagCommit = git(["rev-parse", "--verify", `${ref}^{commit}`],
    "Unable to resolve the release tag to a commit. Confirm the original tag still exists.");
  if (!commitPattern.test(originalCommit) || checkedOut !== originalCommit || tagCommit !== originalCommit) {
    throw new Error("Release SHA mismatch: the checkout and current tag must match the original tag push.");
  }
  const branchCommit = git(["rev-parse", "--verify", `refs/remotes/origin/${releaseBranch}^{commit}`],
    `Unable to resolve origin/${releaseBranch}. Release provenance requires the release branch and full history.`);
  git(["merge-base", "--is-ancestor", originalCommit, branchCommit],
    `Release branch ancestry could not be established: ${originalCommit} must be contained in origin/${releaseBranch}.`);
  return originalCommit;
}

function pushCiStatus(response, repo, commit) {
  if (!Array.isArray(response?.workflow_runs)) {
    throw new Error("The authoritative CI workflow returned an invalid response.");
  }
  const runs = response.workflow_runs.filter(run =>
    run?.head_sha === commit &&
    run.head_branch === releaseBranch &&
    run.head_repository?.full_name?.toLowerCase() === repo.toLowerCase() &&
    run.path === ciWorkflow &&
    run.event === "push" &&
    Number.isSafeInteger(run.id) && run.id > 0
  );
  const success = runs.find(run => run.status === "completed" && run.conclusion === "success");
  const workflow = `https://github.com/${repo}/actions/workflows/ci.yml?query=branch%3A${releaseBranch}`;
  if (!runs.length) {
    return {
      passed: false,
      message: `CI push on ${releaseBranch} for ${commit} is missing. Confirm the candidate was pushed to ${releaseBranch}. ${workflow}`,
    };
  }
  const run = success || runs[0];
  const status = run.status === "completed" ? run.conclusion : run.status;
  const link = `https://github.com/${repo}/actions/runs/${run.id}`;
  const detail = `CI push on ${releaseBranch} for ${commit} reports ${status || "unknown"}. ${link}`;
  if (success) return { passed: true, message: detail };
  const action = run.status !== "completed"
    ? "Wait for this CI run to finish."
    : "Open this run to diagnose the failed jobs. Retry the original CI run after a cancellation or transient failure.";
  return { passed: false, message: `${detail} ${action}` };
}

function verifyCurrentTag(env, gh = (args, message) => runCommand("gh", args, message)) {
  const repo = releaseRepository(env.GITHUB_REPOSITORY);
  const ref = env.GITHUB_REF;
  const expected = env.EXPECTED_RELEASE_COMMIT;
  if (!releaseVersion(ref) || !commitPattern.test(expected)) {
    throw new Error("A verified release tag and commit are required before publication.");
  }
  // The fully qualified ref disambiguates same-named branches and the commits
  // endpoint resolves an annotated tag to its underlying commit.
  const current = gh(["api", `repos/${repo}/commits/${encodeURIComponent(ref)}`, "--jq", ".sha"],
    "Unable to resolve the current release tag. Confirm the tag still exists before retrying.");
  if (current !== expected) {
    throw new Error("The current release tag does not match the verified commit. Stop and recover the original release.");
  }
  const expectedTag = env.EXPECTED_RELEASE_TAG_OBJECT;
  if (!commitPattern.test(expectedTag || "")) {
    throw new Error("The original annotated release tag object is required before publication.");
  }
  const name = ref.slice("refs/tags/".length);
  const getJson = (endpoint, message) => JSON.parse(gh(["api", endpoint], message));
  const reference = getJson(`repos/${repo}/git/ref/tags/${encodeURIComponent(name)}`,
    "Unable to resolve the release tag object.");
  if (reference?.object?.type !== "tag" || reference.object.sha !== expectedTag) {
    throw new Error("The release tag object changed or is not annotated. Stop and recover the original release.");
  }
  const tag = getJson(`repos/${repo}/git/tags/${expectedTag}`,
    "Unable to verify the annotated release tag signature.");
  if (tag?.sha !== expectedTag || tag.tag !== name || tag.object?.type !== "commit" || tag.object.sha !== expected ||
      tag.verification?.verified !== true || tag.verification.reason !== "valid") {
    throw new Error("The annotated release tag must identify the verified commit and have a valid GitHub signature.");
  }
}

function requirePushCI(repo, commit, summary) {
  const result = runCommand("gh", ["api", "--method", "GET",
    `repos/${repo}/actions/workflows/ci.yml/runs`,
    "--raw-field", `branch=${releaseBranch}`,
    "--raw-field", "event=push",
    "--raw-field", `head_sha=${commit}`,
    "--field", "per_page=100",
  ], "Unable to query the authoritative CI workflow. Check Actions read permissions and retry.");
  const { passed, message } = pushCiStatus(JSON.parse(result), repo, commit);
  if (summary) appendFileSync(summary, `## Core push CI\n\n${message}\n`);
  if (!passed) throw new Error(message);
  console.log(message);
}

function verifyRelease(env) {
  const repo = releaseRepository(env.GITHUB_REPOSITORY);
  const commit = releaseCommit(env);
  const tag = runCommand("git", ["rev-parse", "--verify", env.GITHUB_REF], "Unable to resolve the release tag object.");
  verifyCurrentTag({ ...env, EXPECTED_RELEASE_COMMIT: commit, EXPECTED_RELEASE_TAG_OBJECT: tag });
  requirePushCI(repo, commit, env.GITHUB_STEP_SUMMARY);
  if (env.GITHUB_OUTPUT) {
    const { prerelease } = releaseVersion(env.GITHUB_REF);
    appendFileSync(env.GITHUB_OUTPUT, `commit=${commit}\nprerelease=${prerelease}\ntag-object=${tag}\n`);
  }
}

function verifySigningSource(env) {
  const { GITHUB_REPOSITORY: repo, GITHUB_REF: ref, GITHUB_EVENT_NAME: event, GITHUB_SHA: sha,
    EXPECTED_RELEASE_COMMIT: expected } = env;
  if (repo !== "tokentimerch/tokentimer-core" || event !== "workflow_dispatch" || ref !== "refs/heads/main" ||
      !commitPattern.test(expected) || !commitPattern.test(sha)) {
    throw new Error("Release signing requires the exact reviewed main commit.");
  }
  if (sha !== expected) {
    const message = `Signing requested ${expected}, but this run started at ${sha}. Confirm the candidate on main before dispatching again.`;
    if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${message}\n`);
    throw new Error(message);
  }
  if (runCommand("git", ["rev-parse", "HEAD"], "Unable to resolve signing checkout.") !== expected) {
    throw new Error("The signing checkout differs from the run's reviewed main commit.");
  }
  requirePushCI(repo, sha, env.GITHUB_STEP_SUMMARY);
}

if (require.main === module) {
  try {
    if (process.argv[2] === "--verify-tag") verifyCurrentTag(process.env);
    else if (process.argv[2] === "--verify-signing-source") verifySigningSource(process.env);
    else verifyRelease(process.env);
  } catch (error) {
    console.error(error instanceof SyntaxError ? "The authoritative CI workflow returned invalid JSON." : error.message);
    process.exitCode = 1;
  }
}

module.exports = { releaseCommit, releaseVersion, pushCiStatus, verifyCurrentTag };
