"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, generateKeyPairSync, sign } = require("node:crypto");
const { test } = require("node:test");
const { admissionEnvelope, verifyStoreCalibrationAdmission, verifyStoreCalibrationMedia,
  storeCalibrationControllerBindingSha256, verifyStoreCalibrationControllerBinding,
  verifyControlledCalibrationRequest, verifyProtectedCalibrationApproval, verifyCompletedCalibrationTransfer } =
  require("../infra/certops-adcs/store-calibration-admission.cjs");
const { readContext } = require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");
const { storeOperationDeadline, LEGACY_STORE_LEASE_MS, STORE_CALIBRATION_LEASE_MS } =
  require("../infra/certops-adcs/store-lease.cjs");

const sha256 = value => createHash("sha256").update(value).digest("hex");
const role = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, pem: publicKey.export({ format: "pem", type: "spki" }) };
};
const authority = role();
const collectorKey = role();
const native = role();
const envelope = (value, key = authority.privateKey) => {
  const bytes = Buffer.from(JSON.stringify(value));
  return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, key).toString("base64") };
};
const now = Date.parse("2026-12-01T12:00:00.000Z");
const workflowCommit = "a".repeat(40);
const prepared = {
  scope: "store-preparation-inputs-only", mediaSource: "12f570fdc8fc617c821a422ae0e189f916ba46c2",
  registrationDigest: "1".repeat(64), preparationDigest: "2".repeat(64), memberVmId: "original-member",
  custodyDigest: "3".repeat(64), expiresAt: "2026-12-01T13:00:00.000Z",
  controllerTlsCertificateSha256: "5".repeat(64),
};
const collector = { binarySha256: "4".repeat(64), observed: now - 1000 };
const collectorSubmission = envelope({ schema: "collector" }, collectorKey.privateKey);
const privateController = Object.freeze({ apiOrigin: "https://10.64.0.6",
  workspaceId: "11111111-1111-4111-8111-111111111111", nonce: "0".repeat(64),
  databaseSha256: sha256("original PostgreSQL backend"), issuanceSignerSpkiSha256: sha256("protected issuer fence signer") });
const makePermit = () => ({
  schema: "certops-adcs-store-calibration-admission-v1", scope: "store-calibration-install-no-issuance",
  reviewedAt: new Date(now).toISOString(), expiresAt: prepared.expiresAt, workflowCommit,
  preparation: {
    sourceCommit: prepared.mediaSource, registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest, memberVmIdSha256: sha256(prepared.memberVmId),
    mediaReceiptSha256: prepared.custodyDigest, controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
  },
  collectorSubmissionSha256: sha256(Buffer.from(collectorSubmission.receiptBase64, "base64")),
  media: { packageWorkflowCommit: "b".repeat(40), launcherWorkflowCommit: "c".repeat(40),
    archiveSha256: "6".repeat(64), launcherSha256: "7".repeat(64) },
  controllerBindingSha256: storeCalibrationControllerBindingSha256(privateController),
  observationRunId: "d".repeat(32), captureId: "e".repeat(32), lossSource: "cng",
  helpers: {
    scmController: { sourceCommit: "f".repeat(40), buildReceiptSha256: "a".repeat(64),
      binarySha256: "b".repeat(64), publisherLeafSha256: "c".repeat(64) },
    processWitness: { sourceCommit: "d".repeat(40), buildReceiptSha256: "e".repeat(64),
      binarySha256: "f".repeat(64), publisherLeafSha256: "c".repeat(64) },
  },
});
function verify(permit, extra = {}) {
  return verifyStoreCalibrationAdmission({ signed: envelope(permit), publicKey: authority.pem,
    otherReviewKeys: [collectorKey.pem, native.pem], prepared, collector, collectorSubmission,
    workflowCommit, now, ...extra });
}

test("calibration admission authenticates the separate helper builds and exact installed-media selection", () => {
  const permit = verify(makePermit());
  const media = {
    scope: "adcs-named-store-media-metadata", sourceCommit: prepared.mediaSource,
    custodyReceiptSha256: prepared.custodyDigest, packageWorkflowCommit: permit.media.packageWorkflowCommit,
    launcherWorkflowCommit: permit.media.launcherWorkflowCommit, package: { sha256: permit.media.archiveSha256 },
    launcher: { sha256: permit.media.launcherSha256 },
  };
  verifyStoreCalibrationMedia(permit, media);
  assert.throws(() => verifyStoreCalibrationMedia(permit, { ...media, launcher: media.package }));
  const admitted = require("../infra/certops-adcs/store-admitted-main-candidate.json");
  const published = { ...permit, preparation: { ...permit.preparation, sourceCommit: admitted.candidateCommit } };
  const productMedia = { ...media, sourceCommit: admitted.identities.productSource };
  verifyStoreCalibrationMedia(published, productMedia);
  assert.throws(() => verifyStoreCalibrationMedia(published, { ...productMedia, sourceCommit: "ab".repeat(20) }),
    /approved product source/);
  assert.throws(() => verifyStoreCalibrationMedia(permit, { ...media, sourceCommit: admitted.identities.productSource }),
    /approved product source/);
  assert.throws(() => admissionEnvelope(JSON.stringify({ ...collectorSubmission, nativeResults: true })));
});

test("calibration admission refuses an old lease, a read-only reviewer, and a swapped native helper", () => {
  assert.throws(() => verify(makePermit(), { now: Date.parse(prepared.expiresAt) }), /original live lease/);
  assert.throws(() => verify(makePermit(), { otherReviewKeys: [authority.pem] }), /own review authority/);
  assert.throws(() => verify(makePermit(), { signed: envelope(makePermit(), collectorKey.privateKey) }), /Untrusted/);
  assert.throws(() => verify(makePermit(), { workflowCommit: "0".repeat(40) }));
  const permit = makePermit();
  permit.helpers.scmController.binarySha256 = collector.binarySha256;
  assert.throws(() => verify(permit), /distinct binary/);
  assert.throws(() => verify({ ...makePermit(), lossSource: "ca" }), /controlled CNG or Security/);
  assert.throws(() => verify({ ...makePermit(), controllerBindingSha256: "invalid" }));
});

test("a controlled receiver request retains exact lease, member and media binding", () => {
  const request = { ...makePermit(), schema: "certops-adcs-store-controlled-calibration-request-v1" };
  const binding = { prepared, collector, collectorSubmission, workflowCommit, now };
  assert.deepEqual(verifyControlledCalibrationRequest(request, binding), request);
  assert.throws(() => verifyControlledCalibrationRequest(makePermit(), binding));
  assert.throws(() => verifyControlledCalibrationRequest(request, { ...binding,
    prepared: { ...prepared, memberVmId: "different-member" } }));
  assert.throws(() => verifyControlledCalibrationRequest(request, { ...binding, now: Date.parse(prepared.expiresAt) }));
});

test("calibration binds an eight-hour origin and caps native child time separately", () => {
  const long = { ...prepared, leaseCreatedAt: "2026-12-01T05:00:00.000Z" };
  const reviewedAt = "2026-12-01T06:00:00.000Z";
  const earlyCollector = { ...collector, observed: Date.parse(reviewedAt) - 1000 };
  assert.equal(verify({ ...makePermit(), reviewedAt }, { prepared: long, collector: earlyCollector }).reviewedAt, reviewedAt);
  const tooEarly = "2026-12-01T04:59:59.999Z";
  assert.throws(() => verify({ ...makePermit(), reviewedAt: tooEarly }, {
    prepared: long, collector: { ...collector, observed: Date.parse(tooEarly) - 1000 },
  }), /original live lease/);
  assert.throws(() => verify({ ...makePermit(), reviewedAt }, {
    prepared: { ...long, leaseCreatedAt: undefined }, collector: earlyCollector,
  }), /original live lease/);
  assert.equal(storeOperationDeadline(now + STORE_CALIBRATION_LEASE_MS, now), now + LEGACY_STORE_LEASE_MS);
  assert.equal(storeOperationDeadline(now + 30000, now), now + 30000);
  assert.throws(() => storeOperationDeadline(now, now), /Original Store lease/);
  assert.throws(() => storeOperationDeadline(now + STORE_CALIBRATION_LEASE_MS + 1, now), /Original Store lease/);
});

test("the protected receiver admits exactly the manifest approved by the lab operator on the fresh dispatch", async () => {
  const manifest = '{"calibration":"test fixture"}';
  const digest = sha256(manifest);
  const input = { manifest, digest, runId: "19", attempt: "1", repoId: "5", workflowCommit };
  const run = { id: 19, run_attempt: 1, repository: { id: 5 }, head_repository: { id: 5 },
    event: "workflow_dispatch", head_branch: "main", head_sha: workflowCommit, status: "in_progress",
    path: ".github/workflows/certops-adcs-store-private-receiver.yml",
    display_title: "Store receiver / calibration " + digest };
  const reviews = [{ state: "approved", user: { login: "tokentimerch" }, environments: [{ name: "certops-adcs-lab" }] }];
  const read = (selectedRun, selectedReviews) => async route => ({
    "/actions/runs/19": selectedRun,
    "/actions/runs/19/approvals": selectedReviews,
  })[route];
  assert.deepEqual(await verifyProtectedCalibrationApproval(input, read(run, reviews)), {
    runId: "19", attempt: "1", reviewer: "tokentimerch", manifestSha256: digest,
  });
  await assert.rejects(verifyProtectedCalibrationApproval({ ...input, manifest: manifest + " " }, read(run, reviews)));
  await assert.rejects(verifyProtectedCalibrationApproval({ ...input, attempt: "2" }, read(run, reviews)));
  await assert.rejects(verifyProtectedCalibrationApproval(input, read({ ...run, display_title: "different manifest" }, reviews)));
  await assert.rejects(verifyProtectedCalibrationApproval(input, read({ ...run, head_repository: { id: 6 } }, reviews)));
  await assert.rejects(verifyProtectedCalibrationApproval(input, read(run, [])));
  await assert.rejects(verifyProtectedCalibrationApproval(input, read(run, [{ ...reviews[0], state: "rejected" }])));
  await assert.rejects(verifyProtectedCalibrationApproval(input, read(run, [{ ...reviews[0], user: { login: "other" } }])));
  await assert.rejects(verifyProtectedCalibrationApproval(input, read(run, [{ ...reviews[0], environments: [{ name: "other" }] }])));
});

test("the member rereads the same approval after a successful receiver run", async () => {
  const request = { ...makePermit(), schema: "certops-adcs-store-controlled-calibration-request-v1" };
  const custodyReceipt = Buffer.from("fixture receipt");
  const manifest = JSON.stringify({ admission: request, collectorSubmission, custodyReceiptBase64: custodyReceipt.toString("base64") });
  const digest = sha256(manifest);
  const input = { manifest, digest, workflowCommit, runId: "20", signal: AbortSignal.timeout(5000) };
  const run = { id: 20, run_attempt: 1, repository: { id: 1198826052 }, head_repository: { id: 1198826052 },
    event: "workflow_dispatch", head_branch: "main", head_sha: workflowCommit, status: "completed", conclusion: "success",
    path: ".github/workflows/certops-adcs-store-private-receiver.yml", display_title: "Store receiver / calibration " + digest };
  const reviews = [{ state: "approved", user: { login: "tokentimerch" }, environments: [{ name: "certops-adcs-lab" }] }];
  const read = selectedRun => async (route, signal) => {
    assert.equal(signal, input.signal);
    return { "/actions/runs/20": selectedRun, "/actions/runs/20/approvals": reviews }[route];
  };
  assert.deepEqual(await verifyCompletedCalibrationTransfer(input, read(run)), {
    admission: request, collectorSubmission, custodyReceipt,
    approval: { runId: "20", attempt: "1", reviewer: "tokentimerch", manifestSha256: digest },
  });
  await assert.rejects(verifyCompletedCalibrationTransfer(input, read({ ...run, status: "in_progress" })), /has not finished/);
  await assert.rejects(verifyCompletedCalibrationTransfer(input, read({ ...run, conclusion: "failure" })), /did not succeed/);
  await assert.rejects(verifyCompletedCalibrationTransfer(input, read({ ...run, run_attempt: 2 })));
});

test("the dispatch carries only the controller commitment and the member rejects mismatched private coordinates", () => {
  const { nonce, ...expected } = privateController;
  const permit = verify(makePermit());
  assert.deepEqual(verifyStoreCalibrationControllerBinding(permit, privateController), expected);
  const raw = Buffer.from(envelope(permit).receiptBase64, "base64").toString("utf8");
  for (const [field, value] of Object.entries(privateController)) {
    assert.ok(!raw.includes(value));
    assert.throws(() => verify({ ...permit, [field]: value }));
  }
  for (const change of [{ apiOrigin: "https://10.64.0.7" },
    { workspaceId: "22222222-2222-4222-8222-222222222222" }, { nonce: "1".repeat(64) },
    { databaseSha256: sha256("different PostgreSQL backend") }, { issuanceSignerSpkiSha256: sha256("different issuer fence signer") }]) {
    assert.throws(() => verifyStoreCalibrationControllerBinding(permit, { ...privateController, ...change }),
      /do not match the approved calibration request/);
  }
  assert.throws(() => verifyStoreCalibrationControllerBinding(permit, {
    ...privateController, apiOrigin: privateController.apiOrigin + "/path",
  }), /bare HTTPS controller origin/);
});

test("the standard receiver still refuses the measurement-only scope and read-only reviews cannot authorize transfer", () => {
  const receiver = ".github/workflows/certops-adcs-store-private-receiver.yml";
  const env = {
    GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: "tokentimerch/tokentimer-core", GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_REF: "refs/heads/main", GITHUB_WORKFLOW_REF: "tokentimerch/tokentimer-core/" + receiver + "@refs/heads/main",
    GITHUB_SHA: workflowCommit, GITHUB_WORKFLOW_SHA: workflowCommit, GITHUB_REPOSITORY_ID: "5", GITHUB_RUN_ID: "6",
    GH_TOKEN: "local-fixture", STORE_REVIEWED_WORKFLOW_SHA: workflowCommit, STORE_PREPARE_WORKFLOW_SHA: "b".repeat(40),
    STORE_PREPARE_RUN_ID: "7", STORE_PREPARE_ATTEMPT: "1", STORE_REGISTRATION_ARTIFACT_ID: "9",
    STORE_PREPARATION_ARTIFACT_ID: "10", STORE_MEDIA_SOURCE: prepared.mediaSource, STORE_MEDIA_RECEIPT_SHA: prepared.custodyDigest,
  };
  assert.throws(() => readContext(env, receiver), /measurement-only/);
  const bundle = { ...env, STORE_CALIBRATION_TRANSFER_BUNDLE: "{}" };
  assert.throws(() => readContext(bundle, receiver), /explicit calibration receiver mode/);
  assert.throws(() => readContext({ ...bundle, STORE_COLLECTOR_REVIEW: "{}" }, receiver, "calibration-transfer"), /Read-only review/);
  assert.equal(readContext(bundle, receiver, "calibration-transfer").mediaSource, prepared.mediaSource);
});

test("the authenticated issuance fence refuses another backend, replay, live workspace, queued work and pause transitions", async () => {
  const { createStoreCalibrationIssuanceSource, createStoreCalibrationIssuanceCheck, storeCalibrationDatabaseSha256 } =
    require("../infra/certops-adcs/store-calibration-issuance-check.cjs");
  const { workspaceId } = privateController;
  const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const backend = { backend_database: "original", backend_address: "10.1.0.5", backend_port: 5432, backend_started: "1760000000000000" };
  const databaseSha256 = storeCalibrationDatabaseSha256(backend);
  const defaults = { ...backend, read_only: true, certops_paused: true, no_jobs: true, no_enrollments: true, revision: "3" };
  let row = defaults;
  const signal = new AbortController().signal;
  const readOnlyPool = {
    async query(sql, args) {
      assert.match(sql, /pg_postmaster_start_time/);
      assert.match(sql, /certops_distribution_authorization_revision/);
      assert.deepEqual(args, [workspaceId]);
      return { rows: [row] };
    },
  };
  const controller = role();
  const issuanceSignerSpkiSha256 = sha256(createPublicKey(controller.pem).export({ format: "der", type: "spki" }));
  const readRealEvidence = createStoreCalibrationIssuanceSource({ workspaceId, binding, databaseSha256,
    readOnlyPool, signEvidence: bytes => sign(null, bytes, controller.privateKey) });
  let previous;
  let replay = false;
  let corrupt = false;
  async function readEvidence(request, options) {
    if (replay) return previous;
    previous = await readRealEvidence(request, options);
    return corrupt ? { ...previous, signatureBase64: Buffer.alloc(64).toString("base64") } : previous;
  }
  const options = { workspaceId, binding, databaseSha256, issuanceSignerSpkiSha256, issuancePublicKey: controller.pem, readEvidence };
  assert.throws(() => createStoreCalibrationIssuanceCheck({ ...options, issuancePublicKey: native.pem }), /differs from the admitted key/);
  const fence = createStoreCalibrationIssuanceCheck(options);
  function sample(phase) { return fence.verifyIssuanceDisabled({ phase, binding, signal }); }
  assert.throws(() => sample("before"), /before installation/);
  assert.equal(await fence.beforeInstall({ signal }), true);
  assert.equal(await sample("before"), true);
  replay = true;
  await assert.rejects(sample("after"), /original challenge/);
  replay = false;
  corrupt = true;
  await assert.rejects(sample("after"), /Untrusted/);
  corrupt = false;
  row = { ...defaults, backend_started: "1760000000100000" };
  await assert.rejects(sample("after"), /differs from the approved controller backend/);
  for (const change of [{ read_only: false }, { certops_paused: false }, { no_jobs: false }, { no_enrollments: false }, { revision: "5" }]) {
    row = { ...defaults, ...change };
    await assert.rejects(sample("after"));
  }
});

test("installation requires a finite supervisor and waits for verified rollback when its lease is revoked", async () => {
  const { prepareStoreCalibrationInstallation } = require("../infra/certops-adcs/store-calibration-member.cjs");
  const cancellation = new AbortController();
  const binding = { expiresUnixMs: Date.now() + 60000 };
  const request = { command: "fixture", args: ["private fixture identifier"], binding, signal: cancellation.signal };
  await assert.rejects(prepareStoreCalibrationInstallation(undefined, request), /admitted bounded/);
  let began = false;
  let restored = false;
  const supervisor = {
    async prepareWithinLease(original, { signal }) {
      assert.equal(original.binding, binding);
      assert.equal(signal.aborted, false);
      began = true;
      cancellation.abort(new Error("fixture lease revoked"));
      throw new Error(original.args[0]);
    },
    async cancelAndVerifyRollback(original) {
      assert.equal(original.binding, binding);
      await Promise.resolve();
      restored = true;
    },
  };
  await assert.rejects(prepareStoreCalibrationInstallation(supervisor, request),
    { message: "The protected Store preparation failed and the supervisor verified rollback" });
  assert.equal(began, true);
  assert.equal(restored, true);
  const expired = { ...request, binding: { expiresUnixMs: Date.now() - 1 }, signal: new AbortController().signal };
  await assert.rejects(prepareStoreCalibrationInstallation(supervisor, expired), /installation lease elapsed/);
});

test("the reviewed receiver gives the transfer inputs the intended isolated trust and environment", () => {
  const { readFileSync } = require("node:fs");
  const { createRequire } = require("node:module");
  const { join } = require("node:path");
  const { validateWorkflow } = require("./certops-workflow-security");
  const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
  const name = "certops-adcs-store-private-receiver.yml";
  const workflow = yaml.load(readFileSync(join(__dirname, "../.github/workflows", name), "utf8"));
  assert.deepEqual(validateWorkflow(workflow, name), []);
  const receiver = workflow.jobs.receiver;
  assert.equal(receiver.environment, "certops-adcs-lab");
  assert.equal(workflow.on.workflow_dispatch.inputs.calibration_transfer_bundle.required, false);
  assert.equal(workflow.on.workflow_dispatch.inputs.calibration_manifest_sha256.required, false);
  assert.match(workflow["run-name"], /Store receiver \/ calibration \{0\}/);
  assert.equal(receiver.env.STORE_CALIBRATION_ADMISSION_PUBLIC_KEY, "${{ vars.CERTOPS_ADCS_CALIBRATION_ADMISSION_PUBLIC_KEY }}");
  assert.equal(receiver.env.STORE_CALIBRATION_MANIFEST_SHA256, "${{ inputs.calibration_manifest_sha256 }}");
});
