"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { dirname, join } = require("node:path");
const test = require("node:test");

const relative = "../infra/certops-adcs/";
const pins = require(relative + "store-noiis-controller-pins.json");
const collectorReview = require(relative + "store-collector-review.cjs");
const { verifyNativeReview } = require(relative + "store-native-proof-review.cjs");
const { readContext } = require(relative + "store-noiis-qualification-inputs.cjs");
const { reviewControllerSource } = require(relative + "store-controller-source-review.cjs");

const oldSource = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const nativeSource = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const rejectedSource = "15afd51dcc6386f19635094723c5c1c526823d82";
const future = "7".repeat(40);
const custody = "7".repeat(64);
const sha = value => value.repeat(40);
const digest = value => value.repeat(64);
const hash = value => createHash("sha256").update(value).digest("hex");
const now = Date.parse("2026-11-30T16:50:00Z");
const legacySchema = "certops-adcs-store-collector-submission-v1";
const calibratedSchema = "certops-adcs-store-calibration-collector-submission-v1";
const receiver = ".github/workflows/certops-adcs-store-private-receiver.yml";
const standard = ".github/workflows/certops-adcs-store-qualification-preflight.yml";
const sourceReviewWorkflow = ".github/workflows/certops-adcs-store-controller-review.yml";
const proofName = "store-controller-calibration-source-review.json";
const repo = "tokentimerch/tokentimer-core";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const publicPem = publicKey.export({ format: "pem", type: "spki" });

function signed(receipt) {
  const bytes = Buffer.from(JSON.stringify(receipt));
  return {
    receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64"),
    publicKey: publicPem, now,
  };
}

function fixture(source, schema, mediaReceiptSha256 = custody) {
  const prepared = {
    scope: "store-preparation-inputs-only", mediaSource: source, prepareRunId: "20", prepareAttempt: "1",
    prepareWorkflowSha: sha("a"), expiresAt: "2026-11-30T20:00:00Z",
    memberVmId: "11111111-1111-1111-1111-111111111111",
    registrationDigest: digest("b"), preparationDigest: digest("c"), custodyDigest: mediaReceiptSha256,
    controller: { sourceCommit: source, apiImageId: "sha256:" + digest("e"), apiContainerId: digest("f") },
  };
  const receipt = {
    schema, observedAt: "2026-11-30T16:30:00.000Z",
    preparation: {
      sourceCommit: source, workflowCommit: prepared.prepareWorkflowSha, runId: prepared.prepareRunId,
      attempt: prepared.prepareAttempt, expiresAt: prepared.expiresAt, memberVmIdSha256: hash(prepared.memberVmId),
      registrationSha256: prepared.registrationDigest, preparationSha256: prepared.preparationDigest,
      mediaReceiptSha256, apiImageId: prepared.controller.apiImageId, apiContainerId: prepared.controller.apiContainerId,
    },
    collector: {
      sourceCommit: sha("3"), signingWorkflowCommit: sha("3"),
      runId: "30", runAttempt: "2", artifactId: "40", artifactZipSha256: digest("5"),
      binarySha256: digest("4"), authenticodeReadbackSha256: digest("6"),
      publisherLeafSha256: digest("1"), principalSid: "S-1-5-18", procedureSha256: digest("2"),
    },
  };
  return { prepared, receipt, signed: { ...signed(receipt), prepared } };
}

const sourcePin = {
  pull: 1201, baseRef: "main", baseCommit: sha("b"), headRef: "feat/calibration-source-fixture",
  ciRun: 1202, sourceTree: sha("4"), appsTree: sha("5"), apiTree: sha("6"), packagesTree: sha("8"), imageBuildJob: 1203,
};
const sourceReviewRun = { run: 1204, workflowCommit: sha("a"), artifactId: 1205 };
const evidence = {
  scope: "store-controller-calibration-source-review", workflowCommit: sourceReviewRun.workflowCommit,
  sourceCommit: future, sourceTree: sourcePin.sourceTree, apiTree: sourcePin.apiTree, packagesTree: sourcePin.packagesTree,
  ciRun: sourcePin.ciRun, ciAttempt: 1, imageBuildJob: sourcePin.imageBuildJob,
  controllerRuntimeVerified: false, deploymentApproved: false, nativeQualification: "not-run",
  runId: String(sourceReviewRun.run), runAttempt: "1",
};
const { pull, baseRef, baseCommit, headRef, ciRun, apiTree, packagesTree } = sourcePin;
const futurePin = { pull, baseRef, baseCommit, headRef, ciRun, apiTree, packagesTree,
  preparationOnly: true, schema: "certops-adcs-store-controller-v2",
  calibrationMediaReceiptSha256: custody, sourceReview: { ...sourceReviewRun, artifactZipSha256: digest("a") } };
const modules = [
  "store-noiis-controller-source.cjs", "store-native-proof-review.cjs", "store-collector-review.cjs",
  "store-collector-native-review.cjs", "store-calibration-admission.cjs", "store-noiis-qualification-inputs.cjs",
  "store-controller-source-review.cjs", "store-lease.cjs", "store-admitted-main-candidate.cjs",
  "store-admitted-main-candidate.json", "store-noiis-platforms.json",
];

function isolatedRepository(t, fixturePins, sourcePolicy = { selectedCalibrationSource: future,
  calibrationSources: { [future]: sourcePin } }) {
  const parent = realpathSync.native(tmpdir());
  const root = mkdtempSync(join(parent, "tt-store-calibration-pin-"));
  t.after(() => {
    assert.equal(dirname(realpathSync.native(root)).toLowerCase(), parent.toLowerCase());
    rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  });
  const adcs = join(root, "infra", "certops-adcs");
  mkdirSync(adcs, { recursive: true });
  mkdirSync(join(root, "scripts"));
  for (const file of modules) copyFileSync(join(__dirname, relative, file), join(adcs, file));
  for (const file of ["certops-artifact-zip.cjs", "certops-artifact-zip.py", "certops-adcs-store-media-preflight.js"]) {
    copyFileSync(join(__dirname, file), join(root, "scripts", file));
  }
  writeFileSync(join(adcs, "store-noiis-controller-pins.json"), JSON.stringify(fixturePins));
  writeFileSync(join(adcs, "store-controller-source-review-pins.json"), JSON.stringify(sourcePolicy));
  return {
    collector: require(join(adcs, "store-collector-review.cjs")),
    inputs: require(join(adcs, "store-noiis-qualification-inputs.cjs")),
    controller: require(join(adcs, "store-noiis-controller-source.cjs")),
    sourceReview: require(join(adcs, "store-controller-source-review.cjs")).reviewControllerSource,
  };
}

function proofEnvironment(overrides = {}) {
  return { ...env(future, sourceReviewWorkflow, false),
    STORE_REVIEWED_WORKFLOW_SHA: sourceReviewRun.workflowCommit,
    GITHUB_RUN_ID: String(sourceReviewRun.run), GITHUB_RUN_ATTEMPT: "1", ...overrides };
}

function sourceMetadata() {
  const identity = { full_name: repo, id: 91 };
  const { pull, baseRef, baseCommit, headRef, ciRun, sourceTree, appsTree, apiTree, packagesTree, imageBuildJob } = sourcePin;
  const workflowCommit = sourceReviewRun.workflowCommit;
  return {
    ["/pulls/" + pull]: { number: pull, state: "open", base: { repo: identity, ref: baseRef, sha: baseCommit },
      head: { repo: identity, ref: headRef, sha: future } },
    ["/commits/" + future]: { sha: future, commit: { tree: { sha: sourceTree }, verification: { verified: true } } },
    ["/commits/" + workflowCommit]: { sha: workflowCommit, commit: { verification: { verified: true } } },
    ["/actions/runs/" + ciRun]: { id: ciRun, run_attempt: 1, repository: identity,
      head_repository: identity, head_branch: headRef, head_sha: future, event: "workflow_dispatch",
      path: ".github/workflows/ci.yml", status: "completed", conclusion: "success" },
    ["/actions/runs/" + ciRun + "/attempts/1/jobs?per_page=100"]: {
      total_count: 1, jobs: [{ id: imageBuildJob, name: "Docker Build & Security Scan", run_id: ciRun,
        run_attempt: 1, head_sha: future, status: "completed", conclusion: "success",
        steps: ["Build API image", "Scan API image with Grype"].map(name => ({ name, status: "completed", conclusion: "success" })) }],
    },
    ["/git/trees/" + sourceTree]: { sha: sourceTree, truncated: false,
      tree: [{ path: "apps", type: "tree", sha: appsTree }, { path: "packages", type: "tree", sha: packagesTree }] },
    ["/git/trees/" + appsTree]: { sha: appsTree, truncated: false, tree: [{ path: "api", type: "tree", sha: apiTree }] },
  };
}

function proofZip(receipt) {
  return execFileSync(process.platform === "win32" ? "python" : "python3", ["-c", [
    "import io, sys, zipfile",
    "output = io.BytesIO()",
    "with zipfile.ZipFile(output, 'w') as archive:",
    "    archive.writestr(sys.argv[1], sys.stdin.buffer.read())",
    "sys.stdout.buffer.write(output.getvalue())",
  ].join("\n"), proofName], { input: JSON.stringify(receipt), windowsHide: true });
}

function env(source, workflow, calibration, overrides = {}) {
  return {
    GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: repo, GITHUB_REPOSITORY_ID: "91",
    GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_REF: "refs/heads/main",
    GITHUB_WORKFLOW_REF: repo + "/" + workflow + "@refs/heads/main", GITHUB_RUN_ID: "11",
    GITHUB_SHA: sha("a"), GITHUB_WORKFLOW_SHA: sha("a"), STORE_REVIEWED_WORKFLOW_SHA: sha("a"), GH_TOKEN: "fixture",
    STORE_PREPARE_WORKFLOW_SHA: sha("b"), STORE_PREPARE_RUN_ID: "20", STORE_PREPARE_ATTEMPT: "1",
    STORE_REGISTRATION_ARTIFACT_ID: "21", STORE_PREPARATION_ARTIFACT_ID: "22",
    STORE_MEDIA_SOURCE: source, STORE_MEDIA_RECEIPT_SHA: custody,
    ...(calibration && { STORE_CALIBRATION_TRANSFER_BUNDLE: "fixture" }), ...overrides,
  };
}

test("checked-in pins keep exact historical collector evidence and refuse unpinned calibration media", () => {
  assert.equal(Object.hasOwn(pins, future), false);
  assert.equal(Object.hasOwn(pins[oldSource], "calibrationMediaReceiptSha256"), false);
  const old = fixture(oldSource, legacySchema);
  const next = fixture(future, calibratedSchema);
  assert.equal(collectorReview.verifyCollectorSubmission(old.signed).binarySha256, digest("4"));
  assert.deepEqual(collectorReview.verifyCalibrationCollectorSubmission(old.signed),
    collectorReview.verifyCollectorSubmission(old.signed));
  assert.throws(() => collectorReview.verifyCalibrationCollectorSubmission(next.signed), /source is not pinned/);
  assert.throws(() => collectorReview.verifyCalibrationCollectorSubmission(fixture(rejectedSource, calibratedSchema).signed),
    /Superseded checkpoint source is not admitted/);
  assert.throws(() => readContext(env(future, receiver, true, { STORE_CALIBRATION_MEDIA_RECEIPT_SHA256: custody }),
    receiver, "calibration-transfer"), /source is not pinned/);
  assert.equal(readContext(env(oldSource, standard, false)).mediaSource, oldSource);
  assert.equal(readContext(env(oldSource, receiver, true), receiver, "calibration-transfer").mediaSource, oldSource);
});

test("the installed Windows member checks the calibration pin before it can install anything",
  { skip: process.platform !== "win32" }, async t => {
    const { runAdmittedStoreCalibration } = require(relative + "store-calibration-member.cjs");
    const previous = process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB = "1";
    t.after(() => {
      if (previous === undefined) delete process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
      else process.env.CERTOPS_ADCS_DISPOSABLE_LAB = previous;
    });
    const { prepared, signed: { receiptBase64, signatureBase64 } } = fixture(future, calibratedSchema);
    await assert.rejects(runAdmittedStoreCalibration({
      prepared, collectorSubmission: { receiptBase64, signatureBase64 }, keys: { collector: publicPem },
      signal: new AbortController().signal,
    }), /source is not pinned/);
  });

test("no free source selector can produce calibration proof without a repository selection", async t => {
  const { sourceReview } = isolatedRepository(t, pins, { selectedCalibrationSource: null, calibrationSources: {} });
  await assert.rejects(sourceReview(proofEnvironment({ STORE_CONTROLLER_REVIEW_SOURCE: future }),
    () => assert.fail("Read metadata for an unpinned source"), "calibration-source"), /repository allowlist/);
});

test("a repository-selected source can be reviewed without any final media pin", async t => {
  const { sourceReview, controller } = isolatedRepository(t, pins);
  const data = sourceMetadata();
  assert.deepEqual(await sourceReview(proofEnvironment(), route => data[route], "calibration-source"), evidence);
  await assert.rejects(controller.verifyControllerSource({ STORE_MEDIA_SOURCE: future },
    () => assert.fail("Read preparation metadata without a final pin")), /source review alone cannot authorize/);
  await assert.rejects(sourceReview(proofEnvironment({ GITHUB_RUN_ATTEMPT: "2" }),
    () => assert.fail("Read metadata without the original attempt"), "calibration-source"), /original workflow attempt/);
  data["/commits/" + future].commit.verification.verified = false;
  await assert.rejects(sourceReview(proofEnvironment(), route => data[route], "calibration-source"),
    /Candidate signature is unverified/);
});

test("an exact calibration pin requires its signed schema, original preparation and protected mode", t => {
  const { collector, inputs } = isolatedRepository(t, { ...pins, [future]: futurePin });
  const next = fixture(future, calibratedSchema);
  const old = fixture(oldSource, legacySchema);
  assert.equal(collector.verifyCalibrationCollectorSubmission(next.signed).binarySha256, digest("4"));
  assert.equal(collector.verifyCollectorSubmission(old.signed).binarySha256, digest("4"));
  assert.throws(() => collector.verifyCollectorSubmission(next.signed), /different review scope/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission({ ...old.signed, prepared: next.prepared }),
    /different review scope/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission({ ...next.signed, prepared: old.prepared }),
    /different review scope/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission(fixture(future, legacySchema).signed),
    /different review scope/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission(fixture(oldSource, calibratedSchema).signed),
    /different review scope/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission(fixture(future, calibratedSchema, digest("8")).signed),
    /differs from its repository pin/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission({
    ...next.signed, prepared: { ...next.prepared, custodyDigest: digest("8") },
  }), /differs from its repository pin/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission({
    ...next.signed, prepared: { ...next.prepared, scope: "store-calibration-install-no-issuance" },
  }), /store-preparation-inputs-only/);
  assert.throws(() => collector.verifyCalibrationCollectorSubmission({
    ...next.signed, prepared: { ...next.prepared, controller: { ...next.prepared.controller, sourceCommit: oldSource } },
  }));
  assert.throws(() => collector.verifyCalibrationCollectorSubmission({
    ...next.signed, publicKey: generateKeyPairSync("ed25519").publicKey.export({ format: "pem", type: "spki" }),
  }), /Untrusted Store review receipt/);

  assert.equal(inputs.readContext(env(future, receiver, true), receiver, "calibration-transfer").mediaSource, future);
  assert.throws(() => inputs.readContext(env(future, standard, false)), /requires the protected calibration receiver/);
  assert.throws(() => inputs.readContext(env(future, receiver, false), receiver), /requires the protected calibration receiver/);
  assert.throws(() => inputs.readContext(env(future, receiver, true, { STORE_NATIVE_REVIEW_RECEIPT: "fixture" }),
    receiver, "calibration-transfer"), /Read-only review inputs cannot authorize/);
  assert.throws(() => inputs.readContext(env(future, receiver, true, { STORE_MEDIA_RECEIPT_SHA: digest("8") }),
    receiver, "calibration-transfer"), /differs from its repository pin/);

  for (const source of [oldSource, future]) {
    const wrong = signed({ schema: "certops-adcs-native-store-review-v1",
      preparation: {}, installation: {}, noIis: true, postAcceptance: {}, replay: {} });
    assert.throws(() => verifyNativeReview({ ...wrong, prepared: fixture(source, legacySchema).prepared }), {
      expected: nativeSource,
    });
  }
});

test("calibration collector review uses the registered eight-hour origin without widening historical evidence", t => {
  const { collector } = isolatedRepository(t, { ...pins, [future]: futurePin });
  const { prepared, receipt } = fixture(future, calibratedSchema);
  prepared.leaseCreatedAt = "2026-11-30T12:00:00Z";
  receipt.preparation.leaseCreatedAt = prepared.leaseCreatedAt;
  receipt.observedAt = "2026-11-30T12:00:00.000Z";
  const check = (value, verifiedPreparation = prepared) =>
    collector.verifyCalibrationCollectorSubmission({ ...signed(value), prepared: verifiedPreparation });
  assert.equal(check(receipt).observed, Date.parse(prepared.leaseCreatedAt));
  assert.throws(() => check({ ...receipt, observedAt: "2026-11-30T11:59:59.999Z" }), /active protected lease/);
  const swappedOrigin = { ...receipt, preparation: { ...receipt.preparation, leaseCreatedAt: "2026-11-30T12:01:00Z" } };
  assert.throws(() => check(swappedOrigin));
  assert.throws(() => check(receipt, { ...prepared, leaseCreatedAt: undefined }));
  const historical = fixture(oldSource, legacySchema);
  assert.throws(() => collector.verifyCollectorSubmission({ ...signed({ ...historical.receipt, observedAt: receipt.observedAt }),
    prepared: historical.prepared }), /active protected lease/);
});

test("pinned calibration has a read-only result review separate from transfer and trials", async t => {
  const { inputs } = isolatedRepository(t, { ...pins, [future]: futurePin });
  const { signed: { receiptBase64, signatureBase64 } } = fixture(future, calibratedSchema);
  const review = { receiptBase64, signatureBase64 };
  const standardEnv = env(future, standard, false, { STORE_COLLECTOR_REVIEW: JSON.stringify(review) });
  assert.equal(inputs.readContext(standardEnv).calibrationReadback, true);
  assert.throws(() => inputs.readContext({ ...standardEnv, STORE_MEDIA_RECEIPT_SHA: digest("8") }),
    /differs from its repository pin/);
  assert.throws(() => inputs.readContext({ ...standardEnv, STORE_NATIVE_REVIEW_RECEIPT: "fixture" }),
    /cannot verify native evidence/);
  assert.throws(() => inputs.readContext(env(future, receiver, false, { STORE_COLLECTOR_REVIEW: "fixture" }), receiver),
    /requires the protected calibration receiver or a read-only collector review/);
  await assert.rejects(inputs.verifyInputs({ ...standardEnv,
    STORE_COLLECTOR_REVIEW: JSON.stringify({ ...review, calibration: {}, trials: {} }),
  }), /Trial receipts require a separately authorized campaign/);
});

test("a future pin preserves source review and rejects wrong custody before preparation metadata reads", async t => {
  const bytes = proofZip(evidence);
  const pin = { ...futurePin, sourceReview: { ...sourceReviewRun, artifactZipSha256: hash(bytes) } };
  const { controller } = isolatedRepository(t, { ...pins, [future]: pin });
  const context = { STORE_MEDIA_SOURCE: future, STORE_MEDIA_RECEIPT_SHA: digest("8"),
    STORE_EXPECTED_SHA: sha("a"), GITHUB_SHA: sha("a"), STORE_RECOVERY_INFRASTRUCTURE: "1" };
  await assert.rejects(controller.verifyControllerSource(context, () => assert.fail("Read metadata with wrong custody")),
    /differs from its repository pin/);
  const identity = { full_name: repo, id: 91 };
  const { sourceReview } = pin;
  const started = new Date(Date.now() - 1000).toISOString();
  const ended = new Date().toISOString();
  const artifactPath = "/actions/artifacts/" + sourceReview.artifactId;
  const response = {
    ...sourceMetadata(),
    ["/actions/runs/" + sourceReview.run]: { id: sourceReview.run, run_attempt: 1, repository: identity,
      head_repository: identity, head_branch: "main", head_sha: sourceReview.workflowCommit,
      path: sourceReviewWorkflow, event: "workflow_dispatch", status: "completed", conclusion: "success",
      run_started_at: started, updated_at: ended },
    [artifactPath]: { id: sourceReview.artifactId, name: "certops-store-controller-calibration-source-" + future + "-attempt-1",
      digest: "sha256:" + hash(bytes), expired: false, expires_at: new Date(Date.now() + 60_000).toISOString(), created_at: started,
      workflow_run: { id: sourceReview.run, repository_id: identity.id, head_repository_id: identity.id,
        head_branch: "main", head_sha: sourceReview.workflowCommit } },
  };
  const authorized = { ...context, STORE_MEDIA_RECEIPT_SHA: custody };
  response["/commits/" + future].commit.verification.verified = false;
  await assert.rejects(controller.verifyControllerSource(authorized, route => response[route]),
    /signature was not verified/);
  response["/commits/" + future].commit.verification.verified = true;
  response["/actions/runs/" + sourceReview.run].conclusion = "failure";
  await assert.rejects(controller.verifyControllerSource(authorized, route => response[route]), /review did not pass/);
  response["/actions/runs/" + sourceReview.run].conclusion = "success";
  response["/commits/" + sourceReview.workflowCommit].commit.verification.verified = false;
  await assert.rejects(controller.verifyControllerSource(authorized, route => response[route]),
    /Source review workflow signature was not verified/);
  response["/commits/" + sourceReview.workflowCommit].commit.verification.verified = true;
  await controller.verifyControllerSource(authorized, route => response[route], (id, artifact) => {
    assert.equal(id, String(sourceReview.artifactId));
    assert.deepEqual(artifact, response[artifactPath]);
    return bytes;
  });
  const wrong = proofZip({ ...evidence, sourceCommit: oldSource });
  await assert.rejects(controller.verifyControllerSource(authorized, route => response[route], () => wrong));
  const switched = { ...pin, sourceReview: { ...sourceReviewRun, artifactZipSha256: hash(wrong) } };
  const other = isolatedRepository(t, { ...pins, [future]: switched });
  response[artifactPath].digest = "sha256:" + hash(wrong);
  await assert.rejects(other.controller.verifyControllerSource(authorized, route => response[route], () => wrong),
    /proof belongs to a different source or scope/);
});

test("pins cannot convert legacy, rejected or non-measurement sources into calibration media", t => {
  const { controller } = isolatedRepository(t, {
    ...pins, [oldSource]: futurePin,
    [rejectedSource]: { ...futurePin, preparationRejected: true },
    [future]: { ...futurePin, preparationOnly: false },
    [sha("8")]: { ...futurePin, sourceReview: undefined },
    [sha("9")]: { ...futurePin, schema: "certops-adcs-store-controller-v1" },
  });
  assert.throws(() => controller.requireCalibrationMediaPin(oldSource, custody), /Historical collector media/);
  assert.throws(() => controller.requireCalibrationMediaPin(rejectedSource, custody), /Superseded checkpoint source/);
  assert.throws(() => controller.requireCalibrationMediaPin(future, custody), /preparation-only controller/);
  assert.throws(() => controller.requireCalibrationMediaPin(sha("8"), custody), /independent controller source review/);
  assert.throws(() => controller.requireCalibrationMediaPin(sha("9"), custody), /certops-adcs-store-controller-v2/);
  const mismatched = isolatedRepository(t, { ...pins, [future]: { ...futurePin, apiTree: sha("9") } });
  assert.throws(() => mismatched.controller.requireCalibrationMediaPin(future, custody), /pin differs from the source review/);
  const reused = isolatedRepository(t, { ...pins, [future]: { ...futurePin, sourceReview: pins[oldSource].sourceReview } });
  assert.throws(() => reused.controller.requireCalibrationMediaPin(future, custody), /historical source review cannot authorize/);
});
