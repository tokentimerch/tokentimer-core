"use strict";

// The integrated main commit can be checked without an open pull request.
// The product package source is the main descendant whose agent tree matches
// the candidate. Calibration, helper, and collector pins stay on their
// historical commits and keep their own guards. The receipt is the verified
// product custody digest for that same agent tree. Those five identities stay separate
// fields: product source, calibration source, helper source, collector source,
// and the workflow commit. The recorded workflow commit matches the candidate
// because the reviewed push ran ci.yml there. A later workflow checkout is a
// separate input and cannot replace any of the other four sources.

const assert = require("node:assert/strict");
const stored = require("./store-admitted-main-candidate.json");
const pins = require("./store-noiis-controller-pins.json");
const policy = require("./store-controller-source-review-pins.json");

const REPOSITORY = "tokentimerch/tokentimer-core";
const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const CANDIDATE = "79febee43b605785aea76bdaa16ec203bbd9d19b";
const PRODUCT_SOURCE = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
const CALIBRATION_SOURCE = "40a91d891bd0453b1dd2a26971f5a2039cb24940";
const HELPER_SOURCE = "eedcd34b70aab65f0e32284fd3ec72daa728f482";
const COLLECTOR_SOURCE = "da11f446a1df11e8ce7903f5041f056120bce6b7";
const WORKFLOW_COMMIT = CANDIDATE;
const COLLECTOR_UNSIGNED = "eea1760cd3ec18663084e26a342328b398248d55cc4d32611900fdc6878421f4";
const SOURCE_TREE = "06d4585e3f440fa55053231c8f193b4fe80f827a";
const API_TREE = "caabf29cc57bff21482e9ca23957264944f92a11";
const PACKAGES_TREE = "a1ff32c40b2c99eaf2ef0a4fddee55a1839d0df1";
const PUSH_RUN = 47879418899;
const SKIPPED_NATIVE_JOBS = [
  "Windows IIS Material (${{ matrix.os }} / ${{ matrix.store }} / ${{ matrix.key }})",
  "Windows native observed revocation",
];
const INACTIVE = "Admitted main candidate is inactive until a verified media receipt exists";

function admittedMainCandidate(record = stored) {
  const receiptPresent = Object.hasOwn(record, "calibrationMediaReceiptSha256");
  const keys = ["admission", "apiTree", "candidateCommit", "collectorUnsignedSha256", "controllerSchema",
    "identities", "packagesTree", "pushCi", "schema", "sourceTree"];
  if (receiptPresent) keys.push("calibrationMediaReceiptSha256");
  assert.deepEqual(Object.keys(record).sort(), keys.sort());
  assert.equal(record.schema, "certops-adcs-admitted-main-candidate-v1");
  assert.equal(record.admission === "ready", receiptPresent, "Admitted main receipt and admission state disagree");
  assert.equal(record.admission === "inactive", !receiptPresent, "Admitted main receipt and admission state disagree");
  if (receiptPresent) assert.match(record.calibrationMediaReceiptSha256, DIGEST);
  assert.equal(record.candidateCommit, CANDIDATE);
  assert.equal(record.controllerSchema, "certops-adcs-store-controller-v2");
  assert.equal(record.sourceTree, SOURCE_TREE);
  assert.equal(record.apiTree, API_TREE);
  assert.equal(record.packagesTree, PACKAGES_TREE);
  assert.equal(record.collectorUnsignedSha256, COLLECTOR_UNSIGNED);
  const ids = record.identities;
  assert.deepEqual(Object.keys(ids).sort(),
    ["calibrationSource", "collectorSource", "helperSource", "productSource", "workflowCommit"]);
  assert.equal(ids.productSource, PRODUCT_SOURCE);
  assert.equal(ids.calibrationSource, CALIBRATION_SOURCE);
  assert.equal(ids.helperSource, HELPER_SOURCE);
  assert.equal(ids.collectorSource, COLLECTOR_SOURCE);
  assert.equal(ids.workflowCommit, WORKFLOW_COMMIT);
  for (const field of ["productSource", "calibrationSource", "helperSource", "collectorSource"]) {
    assert.notEqual(ids[field], record.candidateCommit, field + " is not the integrated candidate");
  }
  assert.notEqual(ids.productSource, ids.calibrationSource);
  assert.notEqual(ids.productSource, ids.helperSource);
  assert.notEqual(ids.calibrationSource, ids.helperSource);
  assert.notEqual(ids.collectorSource, ids.helperSource);
  assert.notEqual(ids.collectorSource, ids.calibrationSource);
  const ci = record.pushCi;
  assert.deepEqual(Object.keys(ci).sort(),
    ["attempt", "event", "headBranch", "nativeQualification", "passedJobs", "run", "skippedNativeJobs", "workflow"]);
  assert.equal(ci.run, PUSH_RUN);
  assert.equal(ci.attempt, 1);
  assert.equal(ci.event, "push");
  assert.equal(ci.workflow, ".github/workflows/ci.yml");
  assert.equal(ci.headBranch, "main");
  assert.equal(ci.passedJobs, 25);
  assert.equal(ci.nativeQualification, "not-success", "A skipped native job is not success");
  assert.deepEqual([...ci.skippedNativeJobs].sort(), [...SKIPPED_NATIVE_JOBS].sort());
  assert.equal(Object.hasOwn(pins, record.candidateCommit), false,
    "Admitted main candidate cannot replace a historical controller pin");
  assert.equal(Object.hasOwn(policy.calibrationSources, record.candidateCommit), false,
    "Admitted main candidate cannot replace the calibration source review");
  return record;
}

function admittedMainBatchReferences(record = admittedMainCandidate()) {
  const ids = record.identities;
  return {
    candidateCommit: record.candidateCommit,
    productSource: ids.productSource,
    calibrationSource: ids.calibrationSource,
    helperSource: ids.helperSource,
    collectorSource: ids.collectorSource,
    workflowCommit: ids.workflowCommit,
    collectorUnsignedSha256: record.collectorUnsignedSha256,
  };
}

function isAdmittedMainCandidate(source) {
  return source === admittedMainCandidate().candidateCommit;
}

function requireAdmittedMainMedia(source, mediaReceiptSha256) {
  const record = admittedMainCandidate();
  assert.equal(source, record.candidateCommit);
  assert.equal(record.admission, "ready", INACTIVE);
  assert.equal(mediaReceiptSha256, record.calibrationMediaReceiptSha256,
    "Admitted main media receipt differs from its repository record");
  return record;
}

function verifyPushCiJobs(result, record) {
  assert.ok(Array.isArray(result.jobs) && result.jobs.length === result.total_count, "Incomplete push CI jobs");
  assert.equal(result.jobs.length, record.pushCi.passedJobs + record.pushCi.skippedNativeJobs.length,
    "Push CI job count changed");
  for (const name of record.pushCi.skippedNativeJobs) {
    const matches = result.jobs.filter(job => job.name === name);
    assert.equal(matches.length, 1, "Missing reviewed native CI job: " + name);
    assert.equal(matches[0].status, "completed");
    assert.equal(matches[0].conclusion, "skipped", "A skipped native job is not success");
  }
  let passed = 0;
  for (const job of result.jobs) {
    assert.equal(job.status, "completed");
    if (Object.hasOwn(job, "head_sha")) {
      assert.equal(job.head_sha, record.candidateCommit, "Push CI job ran against a different commit");
    }
    if (record.pushCi.skippedNativeJobs.includes(job.name)) continue;
    assert.equal(job.conclusion, "success", "Push CI job did not pass: " + job.name);
    assert.notEqual(job.conclusion, "skipped", "Only the reviewed native jobs may be skipped");
    passed += 1;
  }
  assert.equal(passed, record.pushCi.passedJobs, "Push CI passed-job count changed");
  assert.equal(record.pushCi.nativeQualification, "not-success", "A skipped native job is not success");
}

async function verifyAdmittedMainEvidence(record, read) {
  record = admittedMainCandidate(record);
  const sha = record.candidateCommit;
  const runId = record.pushCi.run;
  const [commit, run, jobs] = await Promise.all([
    read(`/commits/${sha}`),
    read(`/actions/runs/${runId}`),
    read(`/actions/runs/${runId}/attempts/${record.pushCi.attempt}/jobs?per_page=100`),
  ]);
  assert.equal(commit.sha, sha, "Admitted main candidate commit differs");
  assert.equal(commit.commit?.verification?.verified, true, "Admitted main candidate signature was not verified");
  assert.equal(commit.commit?.tree?.sha, record.sourceTree, "Admitted main candidate tree changed");
  assert.equal(run.id, runId, "Unexpected admitted main push CI run");
  assert.equal(run.run_attempt, record.pushCi.attempt, "Unexpected admitted main push CI attempt");
  assert.equal(run.repository?.full_name, REPOSITORY, "Unexpected push CI repository");
  assert.equal(run.head_repository?.full_name, REPOSITORY, "Unexpected push CI head repository");
  assert.equal(run.event, "push", "Admitted main candidate requires the push CI run");
  assert.equal(run.path, record.pushCi.workflow, "Unexpected admitted main CI workflow");
  assert.equal(run.head_branch, "main", "Admitted main push CI was not on main");
  assert.equal(run.head_sha, sha, "Push CI ran against a different commit");
  assert.equal(run.status, "completed", "Admitted main push CI is incomplete");
  assert.equal(run.conclusion, "success", "Admitted main push CI did not pass");
  verifyPushCiJobs(jobs, record);
  return { pushCi: "success", nativeQualification: "not-success" };
}

module.exports = {
  INACTIVE,
  admittedMainCandidate,
  admittedMainBatchReferences,
  isAdmittedMainCandidate,
  requireAdmittedMainMedia,
  verifyAdmittedMainEvidence,
};
