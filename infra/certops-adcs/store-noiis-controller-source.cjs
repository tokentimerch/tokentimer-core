const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { appendFileSync } = require("node:fs");
const pins = require("./store-noiis-controller-pins.json");
const { calibrationSource, calibrationSourceReceipt, HISTORICAL_COLLECTOR_SOURCE, CALIBRATION_SOURCE_RECEIPT } =
  require("./store-controller-source-review.cjs");
const { isAdmittedMainCandidate, requireAdmittedMainMedia, verifyAdmittedMainEvidence } =
  require("./store-admitted-main-candidate.cjs");
const artifactZip = require("../../scripts/certops-artifact-zip.cjs");
const { publicCalibrationCustodyBase64, readGitHubMetadata, verifyMediaPreflight } =
  require("../../scripts/certops-adcs-store-media-preflight.js");

const REPOSITORY = "tokentimerch/tokentimer-core";
const SHA256 = /^[a-f0-9]{64}$/;
const REVIEW_ARTIFACT_LIMIT = 16 * 1024;
const SHA = /^[a-f0-9]{40}$/;

function verifyAcmeMeasurementPin(pin) {
  assert.equal(pin.preparationOnly, true, "An ACME controller pin is only for preparation");
  assert.equal(pin.schema, "certops-adcs-store-controller-v2");
  assert.equal(pin.calibrationMediaReceiptSha256, undefined, "ACME and calibration custody cannot share a pin");
  for (const key of ["sourceTree", "baseCommit", "apiTree", "packagesTree"]) assert.match(pin[key], SHA);
  const reviewed = pin.acmeMeasurement;
  assert.match(reviewed.version, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  for (const key of ["receiptSha256", "qualificationCapabilitiesSha256", "packageWorkflowSha256", "launcherWorkflowSha256"]) {
    assert.match(reviewed[key], SHA256);
  }
  for (const key of ["packageWorkflowCommit", "launcherWorkflowCommit"]) assert.match(reviewed[key], SHA);
  assert.ok(Number.isSafeInteger(pin.pull) && pin.pull > 0);
  assert.ok(Number.isSafeInteger(pin.ciRun) && pin.ciRun > 0);
  assert.equal(pin.baseRef, "main");
  assert.match(pin.headRef, /^feat\/[a-z0-9][a-z0-9/-]*$/);
}

function verifyAcmeControllerCustody(env, reviewed, read) {
  assert.equal(env.STORE_MEDIA_RECEIPT_SHA, reviewed.receiptSha256, "Exact approved ACME Store custody is required");
  const encoded = env.STORE_ACME_CUSTODY_BASE64;
  assert.ok(typeof encoded === "string" && encoded.length <= 22000 && /^[A-Za-z0-9+/]+={0,2}$/.test(encoded),
    "Approved ACME Store pair custody bytes are required");
  const bytes = Buffer.from(encoded, "base64");
  const now = Date.now();
  let canonical;
  try { canonical = publicCalibrationCustodyBase64(bytes, reviewed.receiptSha256, now); }
  catch { throw new Error("Approved ACME Store custody metadata is invalid"); }
  assert.equal(canonical, encoded, "Expected the original canonical custody encoding");
  verifyMediaPreflight(bytes, {
    receiptSha256: reviewed.receiptSha256,
    expectedSource: env.STORE_MEDIA_SOURCE,
    expectedWorkflow: reviewed.packageWorkflowCommit,
    expectedLauncherWorkflow: reviewed.launcherWorkflowCommit,
    now,
    read,
    reviewedAcmeRoute: reviewed,
  });
}

function controllerPin(source, { historicalReceipt = false } = {}) {
  const pin = Object.hasOwn(pins, source) ? pins[source] : undefined;
  assert.ok(!pin?.preparationRejected || (historicalReceipt && pin.preparationOnly === true),
    "Superseded checkpoint source is not admitted for Store preparation");
  if (pin?.acmeMeasurement !== undefined) verifyAcmeMeasurementPin(pin);
  const candidate = calibrationSource(source);
  if (candidate) {
    assert.ok(pin?.calibrationMediaReceiptSha256 !== undefined,
      "Controller source review alone cannot authorize calibration preparation");
  }
  if (pin?.calibrationMediaReceiptSha256 !== undefined) {
    assert.notEqual(source, HISTORICAL_COLLECTOR_SOURCE, "Historical collector media cannot acquire a calibration pin");
    assert.equal(pin.preparationOnly, true, "A calibration pin requires preparation-only controller measurements");
    assert.equal(pin.schema, "certops-adcs-store-controller-v2");
    assert.ok(pin.sourceReview, "A calibration pin requires an independent controller source review");
    assert.ok(candidate, "Calibration media requires a separately allowlisted controller source");
    for (const field of ["pull", "baseRef", "baseCommit", "headRef", "ciRun", "apiTree", "packagesTree"]) {
      assert.equal(pin[field], candidate[field], "Calibration measurement pin differs from the source review: " + field);
    }
    const reviewed = pin.sourceReview;
    const old = pins[HISTORICAL_COLLECTOR_SOURCE].sourceReview;
    assert.ok(Number.isSafeInteger(reviewed.run) && reviewed.run > 0);
    assert.match(reviewed.workflowCommit, /^[a-f0-9]{40}$/);
    assert.ok(reviewed.run !== old.run && reviewed.workflowCommit !== old.workflowCommit,
      "The historical source review cannot authorize calibration media");
    assert.ok(Number.isSafeInteger(reviewed.artifactId) && reviewed.artifactId > 0);
    assert.match(reviewed.artifactZipSha256, SHA256);
    assert.match(pin.calibrationMediaReceiptSha256, SHA256);
  }
  return pin;
}

function requireCalibrationMediaPin(source, mediaReceiptSha256) {
  if (isAdmittedMainCandidate(source)) {
    requireAdmittedMainMedia(source, mediaReceiptSha256);
    return;
  }
  const pinned = controllerPin(source)?.calibrationMediaReceiptSha256;
  assert.ok(pinned !== undefined, "Calibration media source is not pinned");
  assert.equal(mediaReceiptSha256, pinned, "Calibration media custody receipt differs from its repository pin");
}

async function verifyCalibrationSourceReceipt(source, pin, review, read, download) {
  const { artifactId, artifactZipSha256 } = pin.sourceReview;
  const [commit, artifact] = await Promise.all([
    read(`/commits/${review.head_sha}`),
    read(`/actions/artifacts/${artifactId}`),
  ]);
  assert.equal(commit.sha, review.head_sha, "Unexpected source review workflow commit");
  assert.equal(commit.commit?.verification?.verified, true, "Source review workflow signature was not verified");
  assert.equal(artifact.id, artifactId);
  assert.equal(artifact.name, `certops-store-controller-calibration-source-${source}-attempt-${review.run_attempt}`);
  assert.equal(artifact.digest, "sha256:" + artifactZipSha256);
  assert.equal(artifact.expired, false);
  assert.ok(Date.now() < Date.parse(artifact.expires_at), "Controller source proof artifact is unavailable");
  assert.equal(artifact.workflow_run.id, review.id);
  assert.ok(Number.isSafeInteger(review.repository.id) && review.repository.id > 0);
  assert.equal(artifact.workflow_run.repository_id, review.repository.id);
  assert.equal(artifact.workflow_run.head_repository_id, review.repository.id);
  assert.equal(artifact.workflow_run.head_sha, review.head_sha);
  assert.equal(artifact.workflow_run.head_branch, "main");
  const uploaded = Date.parse(artifact.created_at);
  assert.ok(Date.parse(review.run_started_at) <= uploaded && uploaded <= Date.parse(review.updated_at),
    "Controller source proof was not uploaded in the reviewed attempt");
  const bytes = await download(String(artifactId), artifact);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), artifactZipSha256);
  const files = artifactZip.read(bytes);
  assert.deepEqual([...files.keys()], [CALIBRATION_SOURCE_RECEIPT]);
  const report = files.get(CALIBRATION_SOURCE_RECEIPT);
  assert.ok(report.length > 0 && report.length <= 4096, "Invalid controller source receipt size");
  const receipt = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(report));
  assert.deepEqual(receipt, calibrationSourceReceipt(calibrationSource(source), review.head_sha,
    String(review.id), String(review.run_attempt)), "Controller source proof belongs to a different source or scope");
}

async function verifyControllerSource(env, read, download, readMedia = readGitHubMetadata) {
  const source = env.STORE_MEDIA_SOURCE;
  if (isAdmittedMainCandidate(source)) {
    const record = requireAdmittedMainMedia(source, env.STORE_MEDIA_RECEIPT_SHA);
    assert.notEqual(env.STORE_ACME_CONTROLLER_MEASUREMENT, "1", "Admitted main candidate has no ACME measurement");
    assert.match(env.GITHUB_SHA ?? "", /^[a-f0-9]{40}$/, "Invalid protected workflow SHA");
    assert.equal(env.STORE_EXPECTED_SHA, env.GITHUB_SHA, "Protected workflow SHA is not the reviewed commit");
    assert.notEqual(env.GITHUB_SHA, record.identities.productSource, "Workflow commit cannot stand in for the product source");
    assert.notEqual(env.GITHUB_SHA, record.identities.calibrationSource, "Workflow commit cannot stand in for the calibration source");
    assert.notEqual(env.GITHUB_SHA, record.identities.helperSource, "Workflow commit cannot stand in for the helper source");
    assert.notEqual(env.GITHUB_SHA, record.identities.collectorSource, "Workflow commit cannot stand in for the collector source");
    assert.equal(env.STORE_RECOVERY_INFRASTRUCTURE, "1", "Exact candidate needs the recovery controller");
    await verifyAdmittedMainEvidence(record, read);
    return;
  }
  const pin = controllerPin(source);
  const acme = env.STORE_ACME_CONTROLLER_MEASUREMENT === "1";
  assert.equal(acme, Boolean(pin?.acmeMeasurement), "Exact reviewed ACME measurement pin and explicit mode are required");
  if (!pin) return;
  assert.match(env.GITHUB_SHA, /^[a-f0-9]{40}$/, "Invalid protected workflow SHA");
  assert.equal(env.STORE_EXPECTED_SHA, env.GITHUB_SHA, "Protected workflow SHA is not the reviewed commit");
  assert.equal(env.STORE_RECOVERY_INFRASTRUCTURE, "1", "Exact candidate needs the recovery controller");
  if (pin.preparationOnly) {
    assert.match(env.STORE_MEDIA_RECEIPT_SHA ?? "", /^[a-f0-9]{64}$/, "Exact measurement needs the media custody digest");
  }
  if (pin.calibrationMediaReceiptSha256 !== undefined) {
    requireCalibrationMediaPin(source, env.STORE_MEDIA_RECEIPT_SHA);
  }

  const [pull, commit, run] = await Promise.all([
    read(`/pulls/${pin.pull}`),
    read(`/commits/${source}`),
    read(`/actions/runs/${pin.ciRun}`),
  ]);

  // Historical pins still need an open pull request. The integrated main
  // candidate returns above and never reaches this read.
  assert.equal(pull.state, "open", "The reviewed candidate pull request must still be open");
  assert.equal(pull.base?.repo?.full_name, REPOSITORY, "Unexpected pull request base repository");
  assert.equal(pull.base?.ref, pin.baseRef, "Unexpected pull request base branch");
  if (pin.baseCommit) assert.equal(pull.base?.sha, pin.baseCommit, "The reviewed candidate base changed");
  if (acme) {
    const main = await read("/git/ref/heads/main");
    assert.ok(main?.ref === "refs/heads/main" && main.object?.type === "commit" && main.object.sha === env.GITHUB_SHA,
      "Protected ACME preparation no longer matches official main");
  }
  assert.equal(pull.head?.repo?.full_name, REPOSITORY, "Unexpected candidate repository");
  assert.equal(pull.head?.ref, pin.headRef, "Unexpected candidate branch");
  assert.equal(pull.head?.sha, source, "The reviewed candidate head changed");

  assert.equal(commit.sha, source, "Unexpected candidate commit");
  assert.equal(commit.commit?.verification?.verified, true, "Candidate commit signature was not verified");
  if (acme) {
    assert.equal(commit.commit?.tree?.sha, pin.sourceTree, "Candidate source tree changed");
    assert.ok(Array.isArray(commit.parents) && commit.parents.some(parent => parent.sha === pin.baseCommit),
      "The reviewed ACME base is not an original candidate parent");
  }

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
    if (pin.calibrationMediaReceiptSha256 !== undefined) {
      await verifyCalibrationSourceReceipt(source, pin, review, read, download);
    }
  }
  if (acme) {
    verifyAcmeControllerCustody(env, pin.acmeMeasurement, readMedia);
    return pin.acmeMeasurement.receiptSha256;
  }
}

async function main(env = process.env) {
  const acmeCustodyDigest = await verifyControllerSource(env, async (route) => {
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
  }, (id, artifact) => artifactZip.download(REPOSITORY, id, artifact, env.GH_TOKEN, REVIEW_ARTIFACT_LIMIT));
  if (acmeCustodyDigest !== undefined) {
    assert.ok(env.GITHUB_OUTPUT, "Protected ACME controller preflight output is required");
    appendFileSync(env.GITHUB_OUTPUT, "acme_custody_sha256=" + acmeCustodyDigest + "\n");
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { controllerPin, requireCalibrationMediaPin, HISTORICAL_COLLECTOR_SOURCE, verifyControllerSource, main };
