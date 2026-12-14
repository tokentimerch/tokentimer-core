"use strict";

const assert = require("node:assert/strict");
const { spawnSync, execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { tmpdir } = require("node:os");
const { dirname, join } = require("node:path");
const test = require("node:test");

const { requireCalibrationMediaPin, verifyControllerSource } = require("../infra/certops-adcs/store-noiis-controller-source.cjs");
const { reviewControllerSource } = require("../infra/certops-adcs/store-controller-source-review.cjs");
const { readContext, verifyInputs, verifyReceipts } = require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");
const { INACTIVE, admittedMainBatchReferences, admittedMainCandidate, requireAdmittedMainMedia } =
  require("../infra/certops-adcs/store-admitted-main-candidate.cjs");
const controllerPins = require("../infra/certops-adcs/store-noiis-controller-pins.json");
const reviewPins = require("../infra/certops-adcs/store-controller-source-review-pins.json");

const repo = join(__dirname, "..");
const infra = join(repo, "infra", "certops-adcs");
const repository = "tokentimerch/tokentimer-core";
const hash = value => createHash("sha256").update(value).digest("hex");
const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
const record = admittedMainCandidate();
const batch = admittedMainBatchReferences(record);
const fixtureReceipt = "ab".repeat(32);
const receiver = ".github/workflows/certops-adcs-store-private-receiver.yml";
const continuation = ".github/workflows/certops-adcs-store-calibration.yml";
const preflight = ".github/workflows/certops-adcs-store-qualification-preflight.yml";
const modules = [
  "store-noiis-controller-source.cjs", "store-native-proof-review.cjs", "store-collector-review.cjs",
  "store-collector-native-review.cjs", "store-calibration-admission.cjs", "store-noiis-qualification-inputs.cjs",
  "store-controller-source-review.cjs", "store-lease.cjs", "store-admitted-main-candidate.cjs",
  "store-noiis-platforms.json",
];
const scriptFiles = ["certops-artifact-zip.cjs", "certops-artifact-zip.py", "certops-adcs-store-media-preflight.js"];
const recoveryStages = [
  "CERTOPS_STAGE=protected-store-registration-and-expiry-read-back",
  "CERTOPS_STAGE=forest-created-reboot-required",
  "CERTOPS_STAGE=enterprise-ca-service-running",
  "CERTOPS_STAGE=member-joined-reboot-required",
  "CERTOPS_STAGE=store-noiis-clean-member-ready",
  "CERTOPS_STAGE=isolated-template-matrix-published",
  "CERTOPS_STAGE=private-https-control-plane-running",
  "CERTOPS_STAGE=store-noiis-clean-member-ready",
];

function workflowText(name) {
  return readFileSync(join(repo, ".github", "workflows", name), "utf8");
}

function evidenceFor(candidate, change) {
  const sha = candidate.candidateCommit;
  const jobs = [
    ...Array.from({ length: candidate.pushCi.passedJobs }, (_, index) => ({
      name: "passed-" + index, status: "completed", conclusion: "success", head_sha: sha,
    })),
    ...candidate.pushCi.skippedNativeJobs.map(name => ({
      name, status: "completed", conclusion: "skipped", head_sha: sha,
    })),
  ];
  if (change) change(jobs);
  const run = candidate.pushCi.run;
  return {
    [`/commits/${sha}`]: {
      sha, commit: { verification: { verified: true }, tree: { sha: candidate.sourceTree } },
    },
    [`/actions/runs/${run}`]: {
      id: run, run_attempt: candidate.pushCi.attempt, event: "push", path: candidate.pushCi.workflow,
      head_branch: "main", head_sha: sha, status: "completed", conclusion: "success",
      repository: { full_name: repository }, head_repository: { full_name: repository },
    },
    [`/actions/runs/${run}/attempts/${candidate.pushCi.attempt}/jobs?per_page=100`]: {
      total_count: jobs.length, jobs,
    },
  };
}

function readyRepository(t) {
  const parent = realpathSync.native(tmpdir());
  const root = mkdtempSync(join(parent, "tt-admitted-main-"));
  t.after(() => {
    assert.equal(dirname(realpathSync.native(root)).toLowerCase(), parent.toLowerCase());
    rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  });
  const adcs = join(root, "infra", "certops-adcs");
  mkdirSync(adcs, { recursive: true });
  mkdirSync(join(root, "scripts"), { recursive: true });
  for (const file of modules) copyFileSync(join(infra, file), join(adcs, file));
  for (const file of scriptFiles) copyFileSync(join(repo, "scripts", file), join(root, "scripts", file));
  const ready = structuredClone(record);
  ready.admission = "ready";
  ready.calibrationMediaReceiptSha256 = fixtureReceipt;
  writeFileSync(join(adcs, "store-admitted-main-candidate.json"), JSON.stringify(ready));
  copyFileSync(join(infra, "store-noiis-controller-pins.json"), join(adcs, "store-noiis-controller-pins.json"));
  copyFileSync(join(infra, "store-controller-source-review-pins.json"), join(adcs, "store-controller-source-review-pins.json"));
  return {
    ready,
    candidate: require(join(adcs, "store-admitted-main-candidate.cjs")),
    controller: require(join(adcs, "store-noiis-controller-source.cjs")),
    inputs: require(join(adcs, "store-noiis-qualification-inputs.cjs")),
  };
}

function admittedEnv(candidate, workflow, extra = {}) {
  const workflowSha = candidate.identities.workflowCommit;
  return {
    GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: repository, GITHUB_REPOSITORY_ID: "20",
    GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_REF: "refs/heads/main", GITHUB_RUN_ID: "199",
    GITHUB_RUN_ATTEMPT: "1", GITHUB_WORKFLOW_REF: repository + "/" + workflow + "@refs/heads/main",
    GITHUB_SHA: workflowSha, GITHUB_WORKFLOW_SHA: workflowSha, GH_TOKEN: "fixture",
    STORE_REVIEWED_WORKFLOW_SHA: workflowSha, STORE_PREPARE_WORKFLOW_SHA: workflowSha,
    STORE_PREPARE_RUN_ID: "100", STORE_PREPARE_ATTEMPT: "1",
    STORE_REGISTRATION_ARTIFACT_ID: "300", STORE_PREPARATION_ARTIFACT_ID: "400",
    STORE_MEDIA_SOURCE: candidate.candidateCommit, STORE_MEDIA_RECEIPT_SHA: candidate.calibrationMediaReceiptSha256,
    STORE_CALIBRATION_TRANSFER_BUNDLE: "{}", STORE_CALIBRATION_MANIFEST_SHA256: "cd".repeat(32),
    ...extra,
  };
}

function registrationFixture(candidate, custodyDigest) {
  const context = {
    repoId: "20", workflowSha: candidate.identities.workflowCommit, prepareSha: candidate.identities.workflowCommit,
    runId: "100", attempt: "1", registrationId: "300", preparationId: "400",
    mediaSource: candidate.candidateCommit, custodyDigest,
  };
  const registered = {
    schema: "certops-adcs-store-registration-v1", resourceGroup: "tt-certops-100-1",
    runId: context.runId, runAttempt: context.attempt, workflowCommit: context.prepareSha,
    mediaSourceCommit: context.mediaSource, mediaReceiptSha256: custodyDigest,
    workflowOwnedGroupVerified: true, independentExpiryVerified: true,
    registrationNonce: "1".repeat(64), subscriptionSha256: "2".repeat(64),
    provisionClientSha256: "3".repeat(64), cleanupClientSha256: "4".repeat(64),
    janitorRunId: "56", janitorCommit: context.prepareSha,
    createdAt: "2026-10-01T10:00:00.1234567+00:00", observedAt: "2026-10-01T10:12:00Z",
    expiresAt: "2026-10-01T18:00:00.1234567+00:00",
  };
  const report = Buffer.from(JSON.stringify(registered));
  const member = Buffer.from(JSON.stringify({
    scope: "store-noiis-clean-member-readiness", windowsBuild: "20348", architecture: "x64",
    localSystem: true, ownedDomain: true, iisAbsent: true, agentServiceAbsent: true, caRpcPing: true,
  }));
  const infrastructure = Buffer.from(JSON.stringify({
    scope: "store-noiis-infrastructure-preparation", status: "store-noiis-recovery-infrastructure-prepared",
    controllerTlsCertificateSha256: "f".repeat(64), stages: recoveryStages,
    resourceGroup: registered.resourceGroup, workflowCommit: context.prepareSha, sourceCommit: context.mediaSource,
    mediaReceiptSha256: custodyDigest, registrationSha256: hash(report), memberReadinessSha256: hash(member),
    expiresAt: registered.expiresAt, memberName: "windows-agent",
    memberVmId: "12345678-1234-1234-1234-123456789abc",
    qualificationPassed: false, agentInstalledByPreparation: false,
    controller: {
      schema: candidate.controllerSchema, sourceCommit: context.mediaSource,
      apiTree: candidate.apiTree, packagesTree: candidate.packagesTree,
      apiContainerId: "b".repeat(64), apiImageId: "sha256:" + "a".repeat(64),
    },
  }));
  return {
    context,
    maps: [
      new Map([["store-noiis-registration.json", report], ["store-noiis-registration.sha256", Buffer.from(hash(report) + "\n")]]),
      new Map([["store-noiis-infrastructure.json", infrastructure], ["store-noiis-member.json", member]]),
    ],
  };
}

function powershell(script) {
  return spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(script, "utf16le").toString("base64")], { encoding: "utf8", timeout: 60000 });
}

test("historical source identities stay authoritative and the candidate records the verified product custody receipt", () => {
  assert.equal(record.admission, "ready");
  assert.equal(record.calibrationMediaReceiptSha256, "04a37a4018fd210b47022f85f04a818f3cfa2efc110c6f3ca526f814c25bc85e");
  assert.deepEqual(batch, {
    candidateCommit: "79febee43b605785aea76bdaa16ec203bbd9d19b",
    productSource: "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21",
    calibrationSource: "40a91d891bd0453b1dd2a26971f5a2039cb24940",
    helperSource: "eedcd34b70aab65f0e32284fd3ec72daa728f482",
    collectorSource: "da11f446a1df11e8ce7903f5041f056120bce6b7",
    workflowCommit: "79febee43b605785aea76bdaa16ec203bbd9d19b",
    collectorUnsignedSha256: "eea1760cd3ec18663084e26a342328b398248d55cc4d32611900fdc6878421f4",
  });
  assert.notEqual(batch.productSource, batch.collectorSource);
  assert.notEqual(Object.keys(record.identities).indexOf("productSource"),
    Object.keys(record.identities).indexOf("collectorSource"));
  assert.equal(batch.workflowCommit, batch.candidateCommit);
  for (const field of ["productSource", "calibrationSource", "helperSource", "collectorSource"]) {
    assert.notEqual(batch[field], batch.candidateCommit);
  }
  assert.equal(controllerPins[batch.collectorSource].pull, 947);
  assert.equal(controllerPins[batch.calibrationSource].pull, 920);
  assert.equal(controllerPins[batch.calibrationSource].baseCommit, batch.helperSource);
  assert.equal(Object.hasOwn(controllerPins, batch.productSource), false);
  assert.equal(Object.hasOwn(controllerPins[batch.collectorSource], "calibrationMediaReceiptSha256"), false);
  assert.equal(reviewPins.selectedCalibrationSource, null);
  assert.equal(reviewPins.calibrationSources[batch.calibrationSource].pull, 920);
  assert.equal(Object.hasOwn(controllerPins, batch.candidateCommit), false);
  assert.equal(Object.hasOwn(reviewPins.calibrationSources, batch.candidateCommit), false);
  const pilotSource = "${{ inputs.signing_route == 'calibration' && '" + batch.calibrationSource +
    "' || inputs.signing_route == 'product-acme-store' && 'ef2efc77e0fa97904f7077c3352820f9dbfb986b' || '" + batch.productSource + "' }}";
  for (const name of ["windows-agent-signing-pilot.yml", "windows-agent-launcher-signing-pilot.yml"]) {
    const workflow = yaml.load(workflowText(name));
    assert.equal(workflow.env.PILOT_SOURCE, pilotSource);
    assert.equal(workflowText(name).includes(batch.candidateCommit), false);
  }
  const collector = yaml.load(workflowText("windows-store-collector-signing.yml"));
  assert.equal(collector.env.REVIEWED_STORE_HELPER_SOURCE, batch.helperSource);
  assert.equal(collector.env.REVIEWED_IIS_PRODUCT_SOURCE, batch.productSource);
  assert.equal(collector.env.REVIEWED_IIS_PRODUCT_ARCHIVE_SHA256,
    "9ac7761bac5b03cae029d7a96abb0df84a601d0f7078084b5d85c222c6a9dfc3");
  assert.equal(collector.env.REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256, batch.collectorUnsignedSha256);
  const launcher = readFileSync(join(repo, "scripts", "windows-signing-pilot-launcher.ps1"), "utf8");
  assert.match(launcher, new RegExp("\\$sourceCommit = '" + batch.calibrationSource + "'"));
  assert.match(launcher, new RegExp("\\$sourceCommit = '" + batch.productSource + "'"));
  assert.equal(launcher.includes(batch.candidateCommit), false);
  const readCommitObject = (rev) => {
    try {
      return execFileSync("git", ["rev-parse", "--verify", rev], {
        cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    } catch (error) {
      if (error.status !== 128) throw error;
      execFileSync("git", ["fetch", "--depth", "1", "origin", rev.split(/[\^:]/)[0]], { cwd: repo, stdio: "inherit" });
      return execFileSync("git", ["rev-parse", "--verify", rev], { cwd: repo, encoding: "utf8" }).trim();
    }
  };
  assert.equal(readCommitObject(batch.productSource + ":packages/agent"),
    readCommitObject(batch.candidateCommit + ":packages/agent"));
  assert.equal(readCommitObject(batch.candidateCommit + "^{tree}"), record.sourceTree);
  assert.equal(readCommitObject(batch.candidateCommit + ":apps/api"), record.apiTree);
  assert.equal(readCommitObject(batch.candidateCommit + ":packages"), record.packagesTree);
});

test("superseded PR pins cannot admit a new Store diagnostic run", async () => {
  const unread = () => assert.fail("A retired source requested metadata");
  const rejected = /Superseded checkpoint source is not admitted for Store preparation/;
  for (const source of [batch.collectorSource, batch.calibrationSource]) {
    const pin = controllerPins[source];
    const digest = pin.acmeMeasurement?.receiptSha256 ?? pin.calibrationMediaReceiptSha256;
    await assert.rejects(verifyControllerSource({
      GITHUB_SHA: batch.workflowCommit, STORE_EXPECTED_SHA: batch.workflowCommit,
      STORE_MEDIA_SOURCE: source, STORE_MEDIA_RECEIPT_SHA: digest, STORE_RECOVERY_INFRASTRUCTURE: "1",
      STORE_ACME_CONTROLLER_MEASUREMENT: pin.acmeMeasurement ? "1" : "0",
    }, unread, unread, unread), rejected);
    const env = admittedEnv(record, receiver, { STORE_MEDIA_SOURCE: source, STORE_MEDIA_RECEIPT_SHA: digest });
    assert.throws(() => readContext(env, receiver, "calibration-transfer"), rejected);
  }
  assert.throws(() => requireCalibrationMediaPin(batch.calibrationSource,
    controllerPins[batch.calibrationSource].calibrationMediaReceiptSha256), rejected);

  const workflow = ".github/workflows/certops-adcs-store-controller-review.yml";
  await assert.rejects(reviewControllerSource({
    GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: repository, GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_REF: "refs/heads/main", GITHUB_WORKFLOW_REF: repository + "/" + workflow + "@refs/heads/main",
    GITHUB_SHA: batch.workflowCommit, GITHUB_WORKFLOW_SHA: batch.workflowCommit,
    STORE_REVIEWED_WORKFLOW_SHA: batch.workflowCommit, GITHUB_RUN_ID: "9", GITHUB_RUN_ATTEMPT: "1",
  }, unread, "calibration-source"), /No controller calibration source is selected/);
});

test("a different receipt is refused before metadata or native evidence is read", async () => {
  assert.equal(requireAdmittedMainMedia(batch.candidateCommit, record.calibrationMediaReceiptSha256).admission, "ready");
  const env = {
    STORE_MEDIA_SOURCE: batch.candidateCommit, STORE_MEDIA_RECEIPT_SHA: fixtureReceipt,
    GITHUB_SHA: batch.workflowCommit, STORE_EXPECTED_SHA: batch.workflowCommit, STORE_RECOVERY_INFRASTRUCTURE: "1",
  };
  await assert.rejects(verifyControllerSource(env, () => assert.fail("Wrong receipt requested metadata")),
    /differs from its repository record/);
  assert.throws(() => requireAdmittedMainMedia(batch.candidateCommit, fixtureReceipt), /differs from its repository record/);
  const refused = admittedEnv(record, receiver, { STORE_MEDIA_RECEIPT_SHA: fixtureReceipt });
  assert.throws(() => readContext(refused, receiver, "calibration-transfer"), /differs from its repository record/);
  assert.throws(() => readContext({
    ...refused, GITHUB_WORKFLOW_REF: repository + "/" + continuation + "@refs/heads/main",
  }, continuation, "calibration-continuation"), /differs from its repository record/);
  const { context, maps } = registrationFixture(record, fixtureReceipt);
  assert.throws(() => verifyReceipts(...maps, context, Date.parse("2026-10-01T11:00:00Z")), /differs from its repository record/);
  let fetched = false;
  const original = globalThis.fetch;
  globalThis.fetch = () => { fetched = true; throw new Error("Inactive candidate requested metadata"); };
  try {
    await assert.rejects(verifyInputs(refused, receiver, "calibration-transfer"), /differs from its repository record/);
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(fetched, false);
});

test("a ready candidate is checked from the push CI run without an open pull request", async t => {
  const isolated = readyRepository(t);
  const data = evidenceFor(isolated.ready);
  const calls = [];
  const read = route => {
    calls.push(route);
    assert.equal(route.includes("/pulls/"), false);
    assert.equal(Object.hasOwn(data, route), true);
    return data[route];
  };
  assert.deepEqual(await isolated.candidate.verifyAdmittedMainEvidence(isolated.ready, read),
    { pushCi: "success", nativeQualification: "not-success" });
  assert.deepEqual(calls.sort(), Object.keys(data).sort());
  const prepare = {
    STORE_MEDIA_SOURCE: isolated.ready.candidateCommit,
    STORE_MEDIA_RECEIPT_SHA: fixtureReceipt,
    GITHUB_SHA: "a".repeat(40),
    STORE_EXPECTED_SHA: "a".repeat(40),
    STORE_RECOVERY_INFRASTRUCTURE: "1",
  };
  calls.length = 0;
  await isolated.controller.verifyControllerSource(prepare, read);
  assert.equal(calls.some(route => route.includes("/pulls/")), false);

  const unread = () => assert.fail("Rejected candidate requested metadata");
  await assert.rejects(isolated.controller.verifyControllerSource(
    { ...prepare, STORE_MEDIA_RECEIPT_SHA: "cd".repeat(32) }, unread), /differs from its repository record/);
  await assert.rejects(isolated.controller.verifyControllerSource(
    { ...prepare, STORE_RECOVERY_INFRASTRUCTURE: "0" }, unread), /needs the recovery controller/);
  await assert.rejects(isolated.controller.verifyControllerSource(
    { ...prepare, STORE_ACME_CONTROLLER_MEASUREMENT: "1" }, unread), /no ACME measurement/);
  data["/commits/" + isolated.ready.candidateCommit].commit.verification.verified = false;
  await assert.rejects(isolated.candidate.verifyAdmittedMainEvidence(isolated.ready, route => data[route]),
    /signature was not verified/);
  data["/commits/" + isolated.ready.candidateCommit].commit.verification.verified = true;
  const skippedAsSuccess = evidenceFor(isolated.ready, jobs => {
    jobs.find(job => job.name === "Windows native observed revocation").conclusion = "success";
  });
  await assert.rejects(isolated.candidate.verifyAdmittedMainEvidence(isolated.ready, route => skippedAsSuccess[route]),
    /A skipped native job is not success/);
  const dispatch = evidenceFor(isolated.ready);
  dispatch["/actions/runs/" + isolated.ready.pushCi.run].event = "workflow_dispatch";
  await assert.rejects(isolated.candidate.verifyAdmittedMainEvidence(isolated.ready, route => dispatch[route]),
    /requires the push CI run/);
});

test("receiver and continuation accept the candidate references only after a receipt exists", async t => {
  const isolated = readyRepository(t);
  const env = admittedEnv(isolated.ready, receiver);
  const accepted = isolated.inputs.readContext(env, receiver, "calibration-transfer");
  assert.equal(accepted.mediaSource, batch.candidateCommit);
  assert.equal(accepted.workflowSha, batch.workflowCommit);
  assert.equal(accepted.custodyDigest, fixtureReceipt);
  const laterWorkflow = "a".repeat(40);
  const later = isolated.inputs.readContext({
    ...env, GITHUB_SHA: laterWorkflow, GITHUB_WORKFLOW_SHA: laterWorkflow, STORE_REVIEWED_WORKFLOW_SHA: laterWorkflow,
    STORE_PREPARE_WORKFLOW_SHA: laterWorkflow,
  }, receiver, "calibration-transfer");
  assert.equal(later.mediaSource, batch.candidateCommit);
  assert.equal(later.workflowSha, laterWorkflow);
  assert.equal(later.prepareSha, laterWorkflow);
  assert.throws(() => isolated.inputs.readContext({
    ...env, GITHUB_SHA: batch.productSource, GITHUB_WORKFLOW_SHA: batch.productSource,
    STORE_REVIEWED_WORKFLOW_SHA: batch.productSource,
  }, receiver, "calibration-transfer"), /cannot stand in for the product source/);
  assert.throws(() => isolated.inputs.readContext(
    { ...env, STORE_PREPARE_WORKFLOW_SHA: batch.helperSource }, receiver, "calibration-transfer"),
  /cannot stand in for the helper source/);
  assert.throws(() => isolated.inputs.readContext(
    { ...env, STORE_NATIVE_REVIEW_RECEIPT: "fixture" }, receiver, "calibration-transfer"),
  /cannot authorize calibration transfer/);
  assert.throws(() => isolated.inputs.readContext(admittedEnv(isolated.ready, preflight, {
    STORE_CALIBRATION_TRANSFER_BUNDLE: undefined, STORE_CALIBRATION_MANIFEST_SHA256: undefined,
    STORE_NATIVE_REVIEW_RECEIPT: "fixture",
  })), /A skipped native job is not success/);
  assert.throws(() => isolated.inputs.readContext(admittedEnv(isolated.ready, preflight, {
    STORE_CALIBRATION_TRANSFER_BUNDLE: undefined, STORE_CALIBRATION_MANIFEST_SHA256: undefined,
  })), /protected calibration receiver or a read-only collector review/);
  assert.equal(isolated.inputs.readContext(admittedEnv(isolated.ready, preflight, {
    STORE_COLLECTOR_REVIEW: "{}", STORE_CALIBRATION_TRANSFER_BUNDLE: undefined, STORE_CALIBRATION_MANIFEST_SHA256: undefined,
  })).mediaSource, batch.candidateCommit);
  const continued = admittedEnv(isolated.ready, continuation);
  assert.equal(isolated.inputs.readContext(continued, continuation, "calibration-continuation").mediaSource,
    batch.candidateCommit);

  const { context, maps } = registrationFixture(isolated.ready, fixtureReceipt);
  const prepared = isolated.inputs.verifyReceipts(...maps, context, Date.parse("2026-10-01T11:00:00Z"));
  assert.equal(prepared.leaseCreatedAt, "2026-10-01T10:00:00.1234567+00:00");
  assert.equal(prepared.controller.apiTree, isolated.ready.apiTree);
  const wrongTree = registrationFixture(isolated.ready, fixtureReceipt);
  const infrastructure = JSON.parse(wrongTree.maps[1].get("store-noiis-infrastructure.json").toString());
  infrastructure.controller.apiTree = "0".repeat(40);
  wrongTree.maps[1].set("store-noiis-infrastructure.json", Buffer.from(JSON.stringify(infrastructure)));
  assert.throws(() => isolated.inputs.verifyReceipts(...wrongTree.maps, wrongTree.context, Date.parse("2026-10-01T11:00:00Z")));

  const data = evidenceFor(isolated.ready);
  data["/commits/" + isolated.ready.candidateCommit].commit.verification.verified = false;
  const routes = [];
  t.mock.method(globalThis, "fetch", async url => {
    const route = url.slice(("https://api.github.com/repos/" + repository).length);
    routes.push(route);
    assert.equal(Object.hasOwn(data, route), true);
    return { ok: true, json: async () => data[route] };
  });
  await assert.rejects(isolated.inputs.verifyInputs(env, receiver, "calibration-transfer"), /signature was not verified/);
  assert.equal(routes.some(route => route.includes("/pulls/") || route.includes("/artifacts/")), false);
});

test("registration keeps the four-hour lease until the candidate receipt exists", () => {
  const guard = join(infra, "store-noiis-prepare-guard.ps1").replaceAll("'", "''");
  const inactive = powershell(`
    . '${guard}'
    $without = Get-CertOpsStoreRegistrationHours -MediaSource '${batch.candidateCommit}' -MediaReceiptSha256 '${fixtureReceipt}'
    if ($without -ne 4) { throw "inactive candidate returned $without" }
    $historical = Get-CertOpsStoreRegistrationHours -MediaSource '${batch.calibrationSource}' -MediaReceiptSha256 '${controllerPins[batch.calibrationSource].calibrationMediaReceiptSha256}'
    if ($historical -ne 8) { throw "historical calibration returned $historical" }
  `);
  assert.equal(inactive.status, 0, inactive.stderr);
  const parent = realpathSync.native(tmpdir());
  const root = mkdtempSync(join(parent, "tt-admitted-lease-"));
  try {
    copyFileSync(join(infra, "store-noiis-prepare-guard.ps1"), join(root, "store-noiis-prepare-guard.ps1"));
    copyFileSync(join(infra, "store-noiis-controller-pins.json"), join(root, "store-noiis-controller-pins.json"));
    const ready = structuredClone(record);
    ready.admission = "ready";
    ready.calibrationMediaReceiptSha256 = fixtureReceipt;
    writeFileSync(join(root, "store-admitted-main-candidate.json"), JSON.stringify(ready));
    const script = join(root, "store-noiis-prepare-guard.ps1").replaceAll("'", "''");
    const result = powershell(`
      . '${script}'
      $exact = Get-CertOpsStoreRegistrationHours -MediaSource '${batch.candidateCommit}' -MediaReceiptSha256 '${fixtureReceipt}'
      $other = Get-CertOpsStoreRegistrationHours -MediaSource '${batch.candidateCommit}' -MediaReceiptSha256 '${"cd".repeat(32)}'
      if ($exact -ne 8 -or $other -ne 4) { throw "ready candidate returned $exact and $other" }
    `);
    assert.equal(result.status, 0, result.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
