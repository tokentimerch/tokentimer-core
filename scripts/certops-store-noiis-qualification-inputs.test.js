"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { createRequire } = require("node:module");
const { join } = require("node:path");
const { download } = require("./certops-artifact-zip.cjs");
const { validateWorkflow } = require("./certops-workflow-security");
const { readContext, assertVerifiedCommit, verifyRun, verifyArtifact, verifyReceipts, verifyInputs } =
  require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");
const { verifyCollectorSubmission } = require("../infra/certops-adcs/store-collector-review.cjs");
const { main: collectorSubmission } = require("./certops-store-collector-submission");
const controllerPins = require("../infra/certops-adcs/store-noiis-controller-pins.json");

const now = Date.parse("2026-10-01T11:00:00Z");
const hash = value => createHash("sha256").update(value).digest("hex");
const json = value => Buffer.from(JSON.stringify(value));
const context = {
  repoId: "20", workflowSha: "a".repeat(40), prepareSha: "b".repeat(40),
  runId: "100", attempt: "2", registrationId: "300", preparationId: "400",
  mediaSource: "c".repeat(40), custodyDigest: "d".repeat(64),
};
const group = "tt-certops-100-2";
const expires = "2026-10-01T14:00:00.1234567+00:00";
const checkpoint = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const calibrationSource = "40a91d891bd0453b1dd2a26971f5a2039cb24940";
const superseded = "15afd51dcc6386f19635094723c5c1c526823d82";
const recoverySteps = [
  "CERTOPS_STAGE=protected-store-registration-and-expiry-read-back",
  "CERTOPS_STAGE=forest-created-reboot-required",
  "CERTOPS_STAGE=enterprise-ca-service-running",
  "CERTOPS_STAGE=member-joined-reboot-required",
  "CERTOPS_STAGE=store-noiis-clean-member-ready",
  "CERTOPS_STAGE=isolated-template-matrix-published",
  "CERTOPS_STAGE=private-https-control-plane-running",
  "CERTOPS_STAGE=store-noiis-clean-member-ready",
];
const originalMember = {
  scope: "store-noiis-clean-member-readiness", windowsBuild: "20348", architecture: "x64",
  localSystem: true, ownedDomain: true, iisAbsent: true, agentServiceAbsent: true, caRpcPing: true,
};

test("the preflight passes the repository workflow guard with read-only permissions and the exact main condition", () => {
  const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
  const name = "certops-adcs-store-qualification-preflight.yml";
  const workflow = yaml.load(readFileSync(join(__dirname, "../.github/workflows", name), "utf8"));
  assert.deepEqual(validateWorkflow(workflow, name), []);
  for (const mutate of [
    value => { value.permissions = {}; },
    value => { value.jobs.verify.if = "always()"; },
    value => { value.jobs.verify.permissions["id-token"] = "write"; },
    value => { value.jobs.verify.steps[2].env.STORE_NATIVE_REVIEW_PUBLIC_KEY = "${{ inputs.native_review_receipt }}"; },
    value => { value.jobs.verify.steps[2].env.STORE_COLLECTOR_REVIEW_PUBLIC_KEY = "${{ inputs.collector_review }}"; },
    value => { value.jobs.verify.steps[0].with.ref = "${{ inputs.media_source_sha }}"; },
    value => { value.jobs.verify.steps[2]["continue-on-error"] = true; },
  ]) {
    const denied = structuredClone(workflow);
    mutate(denied);
    assert.ok(validateWorkflow(denied, name).length);
  }
});

function preparation({ registration = {}, readiness = {}, member = {} } = {}, fixtureContext = context) {
  const report = json({
    schema: "certops-adcs-store-registration-v1", workflowCommit: fixtureContext.prepareSha,
    resourceGroup: group, runId: context.runId, runAttempt: context.attempt,
    mediaSourceCommit: fixtureContext.mediaSource, mediaReceiptSha256: fixtureContext.custodyDigest,
    workflowOwnedGroupVerified: true, independentExpiryVerified: true,
    registrationNonce: "1".repeat(64), subscriptionSha256: "2".repeat(64),
    provisionClientSha256: "3".repeat(64), cleanupClientSha256: "4".repeat(64),
    janitorRunId: "56", janitorCommit: context.prepareSha,
    createdAt: "2026-10-01T10:00:00.1234567+00:00", observedAt: "2026-10-01T10:12:00Z",
    expiresAt: expires, ...registration,
  });
  const memberBytes = json({ ...originalMember, ...member });
  const infrastructure = json({
    scope: "store-noiis-infrastructure-preparation", status: "store-noiis-infrastructure-prepared",
    resourceGroup: group, workflowCommit: fixtureContext.prepareSha, sourceCommit: fixtureContext.mediaSource,
    mediaReceiptSha256: fixtureContext.custodyDigest, registrationSha256: hash(report),
    memberReadinessSha256: hash(memberBytes), expiresAt: expires, memberName: "windows-agent",
    memberVmId: "12345678-1234-1234-1234-123456789abc",
    qualificationPassed: false, agentInstalledByPreparation: false, ...readiness,
  });
  return [
    new Map([["store-noiis-registration.json", report], ["store-noiis-registration.sha256", Buffer.from(hash(report) + "\r\n")]]),
    new Map([["store-noiis-infrastructure.json", infrastructure], ["store-noiis-member.json", memberBytes]]),
  ];
}

function workflowEnv(input = context) {
  return {
    GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: "tokentimerch/tokentimer-core", GITHUB_REPOSITORY_ID: "20",
    GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_REF: "refs/heads/main", GITHUB_RUN_ID: "199",
    GITHUB_WORKFLOW_REF: "tokentimerch/tokentimer-core/.github/workflows/certops-adcs-store-qualification-preflight.yml@refs/heads/main",
    GH_TOKEN: "fixture", GITHUB_SHA: context.workflowSha, GITHUB_WORKFLOW_SHA: context.workflowSha,
    STORE_REVIEWED_WORKFLOW_SHA: context.workflowSha, STORE_PREPARE_WORKFLOW_SHA: context.prepareSha,
    STORE_PREPARE_RUN_ID: context.runId, STORE_PREPARE_ATTEMPT: context.attempt,
    STORE_REGISTRATION_ARTIFACT_ID: context.registrationId, STORE_PREPARATION_ARTIFACT_ID: context.preparationId,
    STORE_MEDIA_SOURCE: input.mediaSource, STORE_MEDIA_RECEIPT_SHA: input.custodyDigest,
  };
}

test("intake accepts only the exact protected main dispatch and reviewed source inputs", () => {
  const env = workflowEnv();
  assert.deepEqual(readContext(env), context);
  const receiver = ".github/workflows/certops-adcs-store-private-receiver.yml";
  assert.throws(() => readContext(env, receiver));
  const receiverEnv = { ...env, GITHUB_WORKFLOW_REF: "tokentimerch/tokentimer-core/" + receiver + "@refs/heads/main" };
  assert.throws(() => readContext(receiverEnv));
  assert.deepEqual(readContext(receiverEnv, receiver), context);
  const measurement = { ...env, STORE_MEDIA_SOURCE: checkpoint };
  assert.equal(readContext(measurement).mediaSource, checkpoint);
  assert.equal(readContext({ ...measurement, STORE_COLLECTOR_REVIEW: "fixture" }).mediaSource, checkpoint);
  assert.throws(() => readContext({ ...env, STORE_COLLECTOR_REVIEW: "fixture", STORE_NATIVE_REVIEW_SIGNATURE: "fixture" }),
    /separate reviews/);
  assert.throws(() => readContext({ ...receiverEnv, STORE_COLLECTOR_REVIEW: "fixture" }, receiver), /cannot prepare a receiver/);
  assert.throws(() => readContext({ ...env, STORE_MEDIA_SOURCE: superseded }), /Superseded checkpoint source is not admitted/);
  assert.throws(() => readContext({ ...receiverEnv, STORE_MEDIA_SOURCE: superseded }, receiver),
    /Superseded checkpoint source is not admitted/);
  assert.throws(() => readContext({ ...receiverEnv, STORE_MEDIA_SOURCE: checkpoint }, receiver),
    /cannot prepare a receiver/);
  for (const input of ["STORE_NATIVE_REVIEW_RECEIPT", "STORE_NATIVE_REVIEW_SIGNATURE"]) {
    assert.throws(() => readContext({ ...measurement, [input]: "fixture" }), /cannot verify native evidence/);
  }
  for (const mutation of [
    { GITHUB_REPOSITORY: "other/tokentimer-core" }, { GITHUB_REF: "refs/heads/test" },
    { GITHUB_EVENT_NAME: "pull_request_target" }, { GITHUB_WORKFLOW_REF: "other" },
    { GITHUB_WORKFLOW_SHA: context.prepareSha }, { STORE_REVIEWED_WORKFLOW_SHA: context.prepareSha },
    { STORE_PREPARE_RUN_ID: "../100" }, { STORE_PREPARE_ATTEMPT: "02" },
    { STORE_REGISTRATION_ARTIFACT_ID: context.preparationId }, { STORE_MEDIA_RECEIPT_SHA: "missing" },
  ]) assert.throws(() => readContext({ ...env, ...mutation }));
  assert.doesNotThrow(() => assertVerifiedCommit({ sha: context.prepareSha, commit: { verification: { verified: true } } }, context.prepareSha));
  assert.throws(() => assertVerifiedCommit({ sha: context.workflowSha, commit: { verification: { verified: true } } }, context.prepareSha));
  assert.throws(() => assertVerifiedCommit({ sha: context.prepareSha, commit: { verification: { verified: false } } }, context.prepareSha));
});

test("the live continuation entry refuses a receiver without completed success", async t => {
  const continuation = ".github/workflows/certops-adcs-store-calibration.yml";
  const repository = "tokentimerch/tokentimer-core";
  const manifest = JSON.stringify({
    admission: {},
    collectorSubmission: { receiptBase64: "e30=", signatureBase64: "AA==" },
    custodyReceiptBase64: "e30=",
  });
  const run = {
    id: 200, run_attempt: 1,
    repository: { id: 1198826052 }, head_repository: { id: 1198826052 },
    path: ".github/workflows/certops-adcs-store-private-receiver.yml",
    event: "workflow_dispatch", head_branch: "main", head_sha: context.workflowSha,
    status: "in_progress", conclusion: null,
  };
  t.mock.method(globalThis, "fetch", async url => {
    const route = "https://api.github.com/repos/" + repository + "/actions/runs/200";
    assert.ok(url === route || url === route + "/approvals", "Do not fetch receiver artifacts before successful approval");
    return Response.json(url === route ? run : []);
  });
  const env = {
    ...workflowEnv(),
    GITHUB_WORKFLOW_REF: repository + "/" + continuation + "@refs/heads/main",
    GITHUB_RUN_ID: "201",
    GITHUB_RUN_ATTEMPT: "1",
    STORE_RECEIVER_RUN_ID: "200",
    STORE_RECEIVER_ARTIFACT_ID: "202",
    STORE_RECEIVER_RECEIPT_SHA256: "e".repeat(64),
    STORE_CALIBRATION_TRANSFER_BUNDLE: manifest,
    STORE_CALIBRATION_MANIFEST_SHA256: hash(manifest),
  };
  await assert.rejects(verifyInputs(env, continuation, "calibration-continuation"), /receiver has not finished/);
  Object.assign(run, { status: "completed", conclusion: "failure" });
  await assert.rejects(verifyInputs(env, continuation, "calibration-continuation"), /receiver did not succeed/);
});

test("versioned preparation proof binds the selected member platform to measured readiness", () => {
  for (const [windowsVersion, windowsBuild] of [["2019", "17763"], ["2022", "20348"], ["2025", "26100"]]) {
    const registration = { schema: "certops-adcs-store-registration-v2", windowsVersion, language: "en-US" };
    const readiness = { windowsVersion, windowsBuild, language: "en-US" };
    const member = { windowsBuild, language: "en-US" };
    const verified = verifyReceipts(...preparation({ registration, readiness, member }), context, now);
    assert.deepEqual([verified.windowsVersion, verified.windowsBuild, verified.language], [windowsVersion, windowsBuild, "en-US"]);
    for (const change of [
      { registration: { ...registration, windowsVersion: Number(windowsVersion) } },
      { registration: { ...registration, windowsVersion: "2016" } },
      { registration: { ...registration, language: "de-DE" } },
      { readiness: { ...readiness, windowsBuild: "99999" } },
      { member: { ...member, windowsBuild: "99999" } },
      { member: { ...member, language: undefined } },
      { member: { ...member, iisAbsent: false } },
    ]) assert.throws(() => verifyReceipts(...preparation({ registration, readiness, member, ...change }), context, now));
  }
  assert.throws(() => verifyReceipts(...preparation({ member: { windowsBuild: "26100" } }), context, now));
});

test("exact prepare attempt requires separate successful evidence for registration, verification and preparation", () => {
  const run = {
    id: 100, path: ".github/workflows/certops-adcs-store-noiis-prepare.yml", event: "workflow_dispatch",
    head_branch: "main", head_sha: context.prepareSha, run_attempt: 2, repository: { id: 20 },
    head_repository: { id: 20 }, status: "completed", conclusion: "success",
  };
  const rows = ["register", "verify", "prepare"].map(name => ({
    name, run_id: 100, run_attempt: 2, head_sha: context.prepareSha, status: "completed", conclusion: "success",
  }));
  const jobs = { total_count: 3, jobs: rows };
  assert.doesNotThrow(() => verifyRun(run, jobs, context));
  assert.throws(() => verifyRun({ ...run, run_attempt: 3 }, jobs, context));
  assert.throws(() => verifyRun({ ...run, head_repository: { id: 99 } }, jobs, context));
  assert.throws(() => verifyRun({ ...run, path: "lookalike.yml" }, jobs, context));
  for (const replacement of [{ conclusion: "failure" }, { run_attempt: 1 }, { name: "register" }, { run_id: 99 }])
    assert.throws(() => verifyRun(run, { ...jobs, jobs: [rows[0], { ...rows[1], ...replacement }, rows[2]] }, context));
});

test("artifact must belong to the original exact run, repository, attempt name and digest", () => {
  const artifact = {
    id: 300, name: "disposable-store-registration-100-2", expired: false, expires_at: expires,
    digest: "sha256:" + "a".repeat(64), size_in_bytes: 1,
    workflow_run: { id: 100, repository_id: 20, head_repository_id: 20, head_branch: "main", head_sha: context.prepareSha },
  };
  const check = value => verifyArtifact(value, context.registrationId, artifact.name, context, now);
  assert.doesNotThrow(() => check(artifact));
  for (const mutation of [
    { id: 400 }, { name: "disposable-store-registration-100-1" }, { expired: true },
    { expires_at: "2026-10-01T10:59:59Z" }, { size_in_bytes: 65537 }, { digest: "none" },
    { workflow_run: { ...artifact.workflow_run, id: 99 } },
    { workflow_run: { ...artifact.workflow_run, head_sha: context.workflowSha } },
  ]) assert.throws(() => check({ ...artifact, ...mutation }));
});

test("artifact download verifies exact bytes and keeps GitHub credentials off the storage request", async t => {
  const contents = Buffer.from("verified content");
  const artifact = { size_in_bytes: contents.length, digest: "sha256:" + hash(contents) };
  const storage = "https://fixture.blob.core.windows.net/private/file?signature=test";
  const fetchMock = t.mock.method(globalThis, "fetch", async (url, options) => {
    if (typeof url === "string") {
      assert.equal(url, "https://api.github.com/repos/tokentimerch/tokentimer-core/actions/artifacts/300/zip");
      assert.equal(options.headers.Authorization, "Bearer fixture-token");
      assert.equal(options.redirect, "manual");
      return new Response(null, { status: 302, headers: { location: storage } });
    }
    assert.equal(url.href, storage);
    assert.equal(options.headers, undefined);
    assert.equal(options.redirect, "error");
    return new Response(contents);
  });
  const read = metadata => download("tokentimerch/tokentimer-core", "300", metadata, "fixture-token", 64);
  assert.deepEqual(await read(artifact), contents);
  await assert.rejects(read({ ...artifact, digest: "sha256:" + "f".repeat(64) }));
  await assert.rejects(read({ ...artifact, size_in_bytes: contents.length - 1 }));
  await assert.rejects(read({ ...artifact, size_in_bytes: 65 }));
  fetchMock.mock.mockImplementationOnce(async () =>
    new Response(null, { status: 302, headers: { location: "https://fixture.invalid/archive" } }));
  await assert.rejects(read(artifact));
  assert.equal(fetchMock.mock.callCount(), 7);
});

test("joined receipts bind a live four-hour lease, clean member, approved media and distinct cleanup role", () => {
  const receipt = verifyReceipts(...preparation(), context, now);
  assert.equal(receipt.scope, "store-preparation-inputs-only");
  assert.equal(receipt.prepareAttempt, context.attempt);
  assert.equal(receipt.custodyDigest, context.custodyDigest);
  assert.equal(receipt.resourceGroup, group);
  assert.equal(receipt.expiresAt, expires);
  // A recent scheduled janitor may have run on an earlier main commit.
  assert.doesNotThrow(() => verifyReceipts(...preparation({
    registration: { janitorCommit: context.workflowSha },
  }), context, now));
  for (const mutation of [
    { registration: { independentExpiryVerified: false } },
    { registration: { workflowOwnedGroupVerified: "true" } },
    { registration: { cleanupClientSha256: "3".repeat(64) } },
    { registration: { expiresAt: "2026-10-01T15:00:00.1234567+00:00" } },
    { registration: { observedAt: "2026-10-01T11:00:01Z" } },
    { registration: { janitorCommit: "unknown" } },
    { registration: { runAttempt: "1" } },
    { readiness: { status: "failure" } },
    { readiness: { mediaReceiptSha256: "0".repeat(64) } },
    { readiness: { qualificationPassed: true } },
    { readiness: { agentInstalledByPreparation: true } },
    { readiness: { memberReadinessSha256: "0".repeat(64) } },
    { readiness: { memberVmId: "missing" } },
    { member: { agentServiceAbsent: false } },
    { member: { iisAbsent: false } },
    { member: { extra: "unexpected" } },
  ]) assert.throws(() => verifyReceipts(...preparation(mutation), context, now));
  assert.throws(() => verifyReceipts(...preparation(), context, Date.parse(expires)));
  const [registration, readiness] = preparation();
  registration.set("store-noiis-registration.sha256", Buffer.from("0".repeat(64)));
  assert.throws(() => verifyReceipts(registration, readiness, context, now));
  const [otherRegistration, otherReadiness] = preparation();
  otherReadiness.set("other-file.json", Buffer.from("{}"));
  assert.throws(() => verifyReceipts(otherRegistration, otherReadiness, context, now));
});

test("optional recovery readiness binds the private TLS fingerprint and final clean-member observation", () => {
  const readiness = {
    status: "store-noiis-recovery-infrastructure-prepared",
    controllerTlsCertificateSha256: "f".repeat(64), stages: recoverySteps,
  };
  const proof = verifyReceipts(...preparation({ readiness }), context, now);
  assert.equal(proof.controllerTlsCertificateSha256, readiness.controllerTlsCertificateSha256);
  assert.throws(() => verifyReceipts(...preparation({ readiness: { ...readiness, stages: recoverySteps.slice(0, -1) } }), context, now));
  assert.throws(() => verifyReceipts(...preparation({ readiness: { ...readiness, controllerTlsCertificateSha256: undefined } }), context, now));
  assert.throws(() => verifyReceipts(...preparation({ readiness: {
    ...readiness, status: "store-noiis-infrastructure-prepared",
  } }), context, now));
});


test("exact candidate requires bound recovery controller proof; legacy receipts reject new proofs", () => {
  const exact = { ...context, mediaSource: "64cbed03a2b6186f40f5da4373e1b6e1920b8076" };
  const controller = { schema: "certops-adcs-store-controller-v1", sourceCommit: exact.mediaSource,
    apiTree: "c998cf11a7f3a520a77808e9b87f820c338410b2", packagesTree: "ff04990cb69c33dff84d0b90a7112b9f6b480790",
    apiImageId: "sha256:" + "a".repeat(64) };
  const readiness = { status: "store-noiis-recovery-infrastructure-prepared", controllerTlsCertificateSha256: "f".repeat(64),
    stages: ["CERTOPS_STAGE=protected-store-registration-and-expiry-read-back", "CERTOPS_STAGE=forest-created-reboot-required",
      "CERTOPS_STAGE=enterprise-ca-service-running", "CERTOPS_STAGE=member-joined-reboot-required",
      "CERTOPS_STAGE=store-noiis-clean-member-ready", "CERTOPS_STAGE=isolated-template-matrix-published",
      "CERTOPS_STAGE=private-https-control-plane-running", "CERTOPS_STAGE=store-noiis-clean-member-ready"], controller };
  const check = value => verifyReceipts(...preparation({ readiness: value }, exact), exact, now);
  assert.deepEqual(check(readiness).controller, controller);
  for (const bad of [undefined, null, [], { ...controller, schema: "other" }, { ...controller, sourceCommit: context.mediaSource },
    { ...controller, apiTree: "0".repeat(40) }, { ...controller, packagesTree: "0".repeat(40) },
    { ...controller, apiImageId: "sha256:" + "A".repeat(64) }, { ...controller, apiImageId: "a".repeat(64) },
    { ...controller, extra: true }, Object.fromEntries(Object.entries(controller).filter(([key]) => key !== "apiTree"))]) {
    assert.throws(() => check({ ...readiness, controller: bad }));
  }
  assert.throws(() => verifyReceipts(...preparation({}, exact), exact, now));
  assert.throws(() => verifyReceipts(...preparation({ readiness }), context, now));
  assert.doesNotThrow(() => verifyReceipts(...preparation(), context, now));
});

const checkpointContext = { ...context, mediaSource: checkpoint };
const checkpointReadiness = {
  status: "store-noiis-recovery-infrastructure-prepared",
  controllerTlsCertificateSha256: "f".repeat(64), stages: recoverySteps,
  controller: {
    schema: "certops-adcs-store-controller-v2", sourceCommit: checkpoint,
    apiTree: "c998cf11a7f3a520a77808e9b87f820c338410b2", packagesTree: "493a77a828c2d14f38f15a764f8dd5437a7e1e04",
    apiContainerId: "b".repeat(64), apiImageId: "sha256:" + "a".repeat(64),
  },
};

test("receiver and continuation retain the exact origin of a pinned eight-hour calibration", () => {
  const pin = controllerPins[calibrationSource];
  const exact = { ...context, mediaSource: calibrationSource, custodyDigest: pin.calibrationMediaReceiptSha256 };
  const expiresAt = "2026-10-01T18:00:00.1234567+00:00";
  const readiness = { ...checkpointReadiness, expiresAt, controller: {
    ...checkpointReadiness.controller, sourceCommit: calibrationSource, apiTree: pin.apiTree, packagesTree: pin.packagesTree,
  } };
  const prepared = verifyReceipts(...preparation({ registration: { expiresAt }, readiness }, exact), exact, now);
  assert.equal(prepared.leaseCreatedAt, "2026-10-01T10:00:00.1234567+00:00");
  assert.equal(prepared.expiresAt, expiresAt);
  const mismatched = { ...exact, custodyDigest: "0".repeat(64) };
  assert.throws(() => verifyReceipts(...preparation({ registration: { expiresAt }, readiness }, mismatched), mismatched, now),
    /Unapproved Store registration duration/);
  assert.throws(() => verifyReceipts(...preparation({ registration: { expiresAt } }), context, now),
    /Unapproved Store registration duration/);
});

test("checkpoint measurement binds the running API identity, lease and media with a clean member", () => {
  const exact = checkpointContext;
  const readiness = checkpointReadiness;
  const { controller } = readiness;
  const proof = verifyReceipts(...preparation({ readiness }, exact), exact, now);
  assert.equal(proof.scope, "store-preparation-inputs-only");
  assert.deepEqual(proof.controller, controller);
  assert.equal(proof.expiresAt, expires);
  assert.equal(proof.custodyDigest, exact.custodyDigest);
  for (const change of [
    { apiContainerId: undefined }, { apiContainerId: "B".repeat(64) },
    { apiContainerId: "sha256:" + "b".repeat(64) },
    { schema: "certops-adcs-store-controller-v1" }, { packagesTree: "ff04990cb69c33dff84d0b90a7112b9f6b480790" },
  ]) {
    assert.throws(() => verifyReceipts(...preparation({ readiness: {
      ...readiness, controller: { ...controller, ...change },
    } }, exact), exact, now));
  }
  for (const change of [
    { mediaReceiptSha256: "1".repeat(64) }, { expiresAt: "2026-10-01T13:00:00Z" },
    { agentInstalledByPreparation: true }, { qualificationPassed: true },
  ]) {
    assert.throws(() => verifyReceipts(...preparation({ readiness: { ...readiness, ...change } }, exact), exact, now));
  }
  assert.throws(() => verifyReceipts(...preparation({ readiness, member: { agentServiceAbsent: false } }, exact), exact, now));
  assert.throws(() => verifyReceipts(...preparation({ readiness }, exact), exact, Date.parse("2026-10-01T15:00:00Z")));
  assert.throws(() => verifyReceipts(...preparation({ readiness }), context, now), /unsupported for this media/);
});

function zipFixture(files) {
  const script = [
    "import base64,io,json,sys,zipfile",
    "archive = io.BytesIO()",
    "with zipfile.ZipFile(archive, 'w') as package:",
    "    for name,data in json.load(sys.stdin).items():",
    "        package.writestr(name, base64.b64decode(data))",
    "sys.stdout.buffer.write(archive.getvalue())",
  ].join("\n");
  const input = JSON.stringify(Object.fromEntries([...files].map(([name, bytes]) => [name, bytes.toString("base64")])));
  return execFileSync(process.platform === "win32" ? "python" : "python3", ["-c", script], { input, timeout: 10000 });
}

test("ACME controller intake exposes the registered lease origin without extending it", () => {
  const source = "da11f446a1df11e8ce7903f5041f056120bce6b7";
  const pin = controllerPins[source];
  const origin = { ...context, mediaSource: source, custodyDigest: pin.acmeMeasurement.receiptSha256 };
  const controller = { schema: pin.schema, sourceCommit: source, apiTree: pin.apiTree,
    packagesTree: pin.packagesTree, apiContainerId: "8".repeat(64), apiImageId: "sha256:" + "9".repeat(64) };
  const readiness = { status: "store-noiis-recovery-infrastructure-prepared",
    controllerTlsCertificateSha256: "7".repeat(64), stages: recoverySteps, controller };
  const [registration, result] = preparation({ readiness }, origin);
  const record = JSON.parse(registration.get("store-noiis-registration.json"));
  const proof = verifyReceipts(registration, result, origin, now);
  assert.equal(proof.leaseCreatedAt, record.createdAt);
  assert.equal(proof.expiresAt, record.expiresAt);
  const [longer, longerResult] = preparation({ readiness,
    registration: { createdAt: "2026-10-01T06:00:00.1234567+00:00" } }, origin);
  assert.throws(() => verifyReceipts(longer, longerResult, origin, now), /Unapproved Store registration duration/);
});

test("collector custodian can prepare, fingerprint and package the exact signed bytes without exposing private inputs", async t => {
  const directory = mkdtempSync(join(tmpdir(), "store-collector-submission-"));
  const paths = [];
  t.after(() => {
    for (const file of paths) unlinkSync(file);
    rmdirSync(directory);
  });
  const write = (name, bytes) => {
    const file = join(directory, name);
    writeFileSync(file, bytes);
    paths.push(file);
    return file;
  };
  const [registration, readiness] = preparation({ readiness: checkpointReadiness }, checkpointContext);
  const registrationZip = zipFixture(registration);
  const preparationZip = zipFixture(readiness);
  const binary = Buffer.from("MZ software fixture");
  const publisherLeafSha256 = "a".repeat(64);
  const archive = zipFixture(new Map([["store-collector.exe", binary], ["authenticode.json", json({
    publisher: "Software fixture", publisherSha256: publisherLeafSha256, sha256: hash(binary),
    timestamp: "2026-10-01T10:30:00.0000000Z", timestampSignerSha256: "b".repeat(64),
  })]]));
  const coordinates = {
    context: checkpointContext,
    registrationZipSha256: hash(registrationZip),
    preparationZipSha256: hash(preparationZip),
    build: {
      sourceCommit: "4".repeat(40), signingWorkflowCommit: "4".repeat(40),
      runId: "30", runAttempt: "2", artifactId: "40", artifactZipSha256: hash(archive), publisherLeafSha256,
    },
  };
  const procedure = Buffer.from("Private fixture procedure should appear only as a digest.");
  const args = ["prepare", write("coordinates.json", json(coordinates)), write("registration.zip", registrationZip),
    write("preparation.zip", preparationZip), write("collector.zip", archive), write("procedure.txt", procedure)];
  const prepared = verifyReceipts(registration, readiness, checkpointContext, now);
  const receipt = collectorSubmission(args, now);
  assert.ok(Buffer.isBuffer(receipt));
  assert.equal(receipt.includes(procedure), false);
  assert.equal(receipt.includes(prepared.memberVmId), false);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ format: "pem", type: "spki" });
  const pemFile = write("custodian.pem", pem);
  const expectedKey = hash(publicKey.export({ format: "der", type: "spki" }));
  assert.deepEqual(collectorSubmission(["key", pemFile]), { algorithm: "Ed25519", spkiSha256: expectedKey });
  assert.throws(() => collectorSubmission(["key", write("invalid.pem", "not a public key")]));
  const offlineSignature = write("custodian.bin", sign(null, receipt, privateKey));
  const submit = ["package", write("receipt.json", receipt), offlineSignature, pemFile, expectedKey];
  const input = collectorSubmission(submit);
  assert.ok(Buffer.from(input.receiptBase64, "base64").equals(receipt));
  const approved = verifyCollectorSubmission({ ...input, publicKey: pem, prepared, now });
  assert.equal(approved.procedureSha256, hash(procedure));
  assert.equal(approved.binarySha256, hash(binary));

  await t.test("protected preflight verifies the archive and refuses a trial review without its calibration", async t => {
    const prepareRun = {
      id: 100, path: ".github/workflows/certops-adcs-store-noiis-prepare.yml", event: "workflow_dispatch",
      head_branch: "main", head_sha: context.prepareSha, run_attempt: 2, repository: { id: 20 },
      head_repository: { id: 20 }, status: "completed", conclusion: "success",
    };
    const collectorRun = { ...prepareRun, id: 30, head_sha: approved.signingWorkflowCommit,
      path: ".github/workflows/windows-store-collector-signing.yml",
      run_started_at: "2026-10-01T10:30:00Z", updated_at: "2026-10-01T10:45:00Z" };
    const jobs = ["register", "verify", "prepare"].map(name => ({ name, run_id: 100, run_attempt: 2,
      head_sha: context.prepareSha, status: "completed", conclusion: "success" }));
    const metadata = new Map([
      ["/actions/runs/100", prepareRun], ["/actions/runs/30/attempts/2", collectorRun],
      ["/actions/runs/100/attempts/2/jobs?per_page=100", { total_count: 3, jobs }],
    ]);
    for (const sha of [context.workflowSha, context.prepareSha, checkpoint, approved.sourceCommit, approved.signingWorkflowCommit]) {
      metadata.set(`/commits/${sha}`, { sha, commit: { verification: { verified: true } } });
    }
    const blobs = new Map();
    for (const [id, name, bytes, run] of [
      [300, "disposable-store-registration-100-2", registrationZip, prepareRun],
      [400, "disposable-store-noiis-preparation-2", preparationZip, prepareRun],
      [40, "certops-store-collector-signed-attempt-2", archive, collectorRun],
    ]) {
      metadata.set(`/actions/artifacts/${id}`, { id, name, size_in_bytes: bytes.length, expired: false,
        expires_at: expires, created_at: "2026-10-01T10:40:00Z", digest: `sha256:${hash(bytes)}`,
        workflow_run: { id: run.id, repository_id: 20, head_repository_id: 20, head_branch: "main", head_sha: run.head_sha } });
      const blob = `https://fixture.blob.core.windows.net/private/${id}`;
      blobs.set(blob, bytes);
      metadata.set(`/actions/artifacts/${id}/zip`, blob);
    }
    t.mock.method(Date, "now", () => now + 1000);
    t.mock.method(globalThis, "fetch", async url => {
      if (url instanceof URL) {
        assert.ok(blobs.has(url.href));
        return new Response(blobs.get(url.href));
      }
      const resource = url.split("/repos/tokentimerch/tokentimer-core")[1];
      assert.ok(metadata.has(resource));
      const value = metadata.get(resource);
      if (typeof value === "string") return new Response(null, { status: 302, headers: { location: value } });
      return Response.json(value);
    });

    const nativeReviewer = generateKeyPairSync("ed25519");
    const env = { ...workflowEnv(checkpointContext), STORE_COLLECTOR_REVIEW_PUBLIC_KEY: pem,
      STORE_NATIVE_REVIEW_PUBLIC_KEY: nativeReviewer.publicKey.export({ format: "pem", type: "spki" }) };
    const verify = review => verifyInputs({ ...env, STORE_COLLECTOR_REVIEW: JSON.stringify(review) });
    assert.equal((await verify(input)).collectorVerification, "submission");
    await assert.rejects(verify({ ...input, trials: {} }), /requires a collector calibration/);
    await assert.rejects(verify({ ...input, calibration: input }), /Untrusted Store review/);
    await assert.rejects(verify({ ...input, runNative: true }));

    const observedCalibration = {
      schema: "certops-adcs-store-collector-calibration-v1",
      binding: { collectorSubmissionSha256: hash(receipt), runningCollectorSha256: hash(binary),
        principalSid: "S-1-5-18", workflowCommit: context.workflowSha },
      observation: { armedAt: "2026-10-01T11:00:00.000Z", lossDetectedAt: "2026-10-01T11:00:00.001Z",
        drainedAt: "2026-10-01T11:00:00.002Z", readBackAt: "2026-10-01T11:00:00.003Z", continuousUntilLoss: true,
        originalProcessesDrained: true, records: Object.fromEntries(
          ["ca", "security", "etw", "runtime", "lossSignal", "processDrainage"].map(name => [name, hash(name)])) },
    };
    function signedCalibrationAt(reviewedAt) {
      const bytes = json({ ...observedCalibration, reviewedAt });
      return { receiptBase64: bytes.toString("base64"),
        signatureBase64: sign(null, bytes, nativeReviewer.privateKey).toString("base64") };
    }
    await assert.rejects(verify({ ...input, calibration: signedCalibrationAt("2026-10-01T11:00:00.000Z") }),
      /within the original lease/);
    const calibration = signedCalibrationAt("2026-10-01T11:00:00.004Z");
    assert.equal((await verify({ ...input, calibration })).collectorVerification, "calibration");
    await assert.rejects(verify({ ...input, calibration, trials: input }), /Untrusted Store review/);
  });

  assert.throws(() => collectorSubmission([...submit.slice(0, -1), "0".repeat(64)]), /fingerprint differs/);
  writeFileSync(submit[1], Buffer.concat([receipt, Buffer.from(" ")]));
  assert.throws(() => collectorSubmission(submit), /Untrusted Store review/);
  const tooMuch = json({ ...JSON.parse(receipt), procedure: "Private fixture procedure" });
  writeFileSync(submit[1], tooMuch);
  writeFileSync(offlineSignature, sign(null, tooMuch, privateKey));
  assert.throws(() => collectorSubmission(submit));
  assert.throws(() => collectorSubmission(args, Date.parse(expires)), /lease is unavailable/);
  writeFileSync(args[4], Buffer.concat([archive, Buffer.from("changed")]));
  assert.throws(() => collectorSubmission(args, now), /archive differs/);
  writeFileSync(args[2], preparationZip);
  assert.throws(() => collectorSubmission(args, now), /Exact preparation ZIP digest/);
});

test("refuses intake of a clean preparation receipt for the superseded source", () => {
  const retired = { ...context, mediaSource: superseded };
  assert.throws(() => verifyReceipts(...preparation({}, retired), retired, now),
    /Superseded checkpoint source is not admitted/);
});
