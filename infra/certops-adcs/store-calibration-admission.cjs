"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { storeLeaseCreatedAt } = require("./store-lease.cjs");
const { admittedMainCandidate, isAdmittedMainCandidate } = require("./store-admitted-main-candidate.cjs");

const SCHEMA = "certops-adcs-store-calibration-admission-v1";
const CONTROLLED_SCHEMA = "certops-adcs-store-controlled-calibration-request-v1";
const SCOPE = "store-calibration-install-no-issuance";
const COMMIT = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const RUN = /^[a-f0-9]{32}$/;
const GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const CORE_REPOSITORY_ID = "1198826052";
const CORE_API = "https://api.github.com/repos/tokentimerch/tokentimer-core";
const sha256 = value => createHash("sha256").update(value).digest("hex");

function exact(value, names) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  assert.deepEqual(Object.keys(value).sort(), [...names].sort());
}

function admissionEnvelope(value) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= 16384,
    "A bounded, signed calibration admission is required");
  const signed = JSON.parse(value);
  exact(signed, ["receiptBase64", "signatureBase64"]);
  return signed;
}

function readCalibrationTransfer(value, controlled) {
  assert.ok(typeof value === "string" && value.length <= 48000, "Calibration transfer bundle exceeds input limit");
  const bundle = JSON.parse(value);
  exact(bundle, ["admission", "collectorSubmission", "custodyReceiptBase64"]);
  const admission = controlled ? bundle.admission : admissionEnvelope(JSON.stringify(bundle.admission));
  const collectorSubmission = admissionEnvelope(JSON.stringify(bundle.collectorSubmission));
  assert.ok(typeof bundle.custodyReceiptBase64 === "string");
  const custodyReceipt = Buffer.from(bundle.custodyReceiptBase64, "base64");
  assert.ok(custodyReceipt.length > 0 && custodyReceipt.toString("base64") === bundle.custodyReceiptBase64,
    "Invalid custody receipt encoding");
  return { admission, collectorSubmission, custodyReceipt };
}

// This signature authorizes the calibration-specific transfer and member
// installation. A collector submission and a native results review each
// authenticate evidence within their own scope.
function verifyStoreCalibrationAdmission({ signed, publicKey, otherReviewKeys, prepared, collector,
  collectorSubmission, workflowCommit, now = Date.now() }) {
  const authority = readReviewKey(publicKey);
  assert.ok(otherReviewKeys.length > 0 && otherReviewKeys.every(pem => !authority.equals(readReviewKey(pem))),
    "Calibration admission requires its own review authority");
  const permit = readSignedReview({ ...signed, publicKey });
  return verifyCalibrationRequest(permit, SCHEMA, { prepared, collector, collectorSubmission, workflowCommit, now });
}

function verifyCalibrationRequest(permit, schema, { prepared, collector, collectorSubmission, workflowCommit,
  now = Date.now() }) {
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  exact(permit, ["schema", "scope", "reviewedAt", "expiresAt", "workflowCommit", "preparation",
    "collectorSubmissionSha256", "media", "controllerBindingSha256", "observationRunId", "captureId", "lossSource", "helpers"]);
  assert.equal(permit.schema, schema);
  assert.equal(permit.scope, SCOPE);
  assert.match(workflowCommit, COMMIT);
  assert.equal(permit.workflowCommit, workflowCommit);
  assert.deepEqual(permit.preparation, {
    sourceCommit: prepared.mediaSource,
    registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest,
    memberVmIdSha256: sha256(prepared.memberVmId),
    mediaReceiptSha256: prepared.custodyDigest,
    controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
  });
  assert.match(prepared.controllerTlsCertificateSha256, DIGEST);
  assert.match(permit.controllerBindingSha256, DIGEST);
  assert.equal(permit.expiresAt, prepared.expiresAt);
  const reviewed = Date.parse(permit.reviewedAt);
  const expiry = Date.parse(permit.expiresAt);
  assert.ok(Number.isFinite(reviewed) && new Date(reviewed).toISOString() === permit.reviewedAt
    && reviewed >= Math.max(collector.observed, storeLeaseCreatedAt(prepared)) && reviewed <= now && now < expiry,
  "Calibration admission must belong to the original live lease and signed collector readback");
  assert.equal(permit.collectorSubmissionSha256, sha256(Buffer.from(collectorSubmission.receiptBase64, "base64")));
  for (const id of [permit.observationRunId, permit.captureId]) assert.match(id, RUN);
  assert.notEqual(permit.observationRunId, permit.captureId);
  assert.ok(permit.lossSource === "cng" || permit.lossSource === "security",
    "Calibration requires a controlled CNG or Security observation loss");

  exact(permit.media, ["packageWorkflowCommit", "launcherWorkflowCommit", "archiveSha256", "launcherSha256"]);
  for (const field of ["packageWorkflowCommit", "launcherWorkflowCommit"]) assert.match(permit.media[field], COMMIT);
  for (const field of ["archiveSha256", "launcherSha256"]) assert.match(permit.media[field], DIGEST);
  exact(permit.helpers, ["scmController", "processWitness"]);
  const binaries = new Set([collector.binarySha256, permit.media.launcherSha256]);
  for (const helper of Object.values(permit.helpers)) {
    exact(helper, ["sourceCommit", "buildReceiptSha256", "binarySha256", "publisherLeafSha256"]);
    assert.match(helper.sourceCommit, COMMIT);
    for (const field of ["buildReceiptSha256", "binarySha256", "publisherLeafSha256"]) assert.match(helper[field], DIGEST);
    assert.ok(!binaries.has(helper.binarySha256), "A distinct binary is required for each native helper");
    binaries.add(helper.binarySha256);
  }
  return permit;
}

// The manifest is a reviewed request. The member checks the protected run
// again before it can use the same bytes for installation.
async function verifyProtectedReceiverApproval({ manifest, digest, runId, attempt, repoId, workflowCommit }, read, completed, profile) {
  assert.ok(profile === "calibration" || profile === "acme-store");
  const title = profile === "calibration" ? "Store receiver / calibration " : "Store receiver / ACME ";
  assert.match(digest, DIGEST);
  assert.equal(sha256(manifest), digest, "Controlled calibration manifest bytes changed");
  assert.match(runId, /^[1-9][0-9]{0,15}$/);
  // GitHub's review history is run-wide, so a fresh dispatch keeps the
  // approval attributable to the attempt that is executing.
  assert.equal(attempt, "1", "Dispatch a fresh controlled calibration request");
  const route = "/actions/runs/" + runId;
  const [run, approvals] = await Promise.all([read(route), read(route + "/approvals")]);
  assert.equal(String(run.id), runId);
  assert.equal(String(run.run_attempt), attempt);
  assert.equal(String(run.repository.id), repoId);
  assert.equal(String(run.head_repository.id), repoId);
  assert.equal(run.path, ".github/workflows/certops-adcs-store-private-receiver.yml");
  assert.equal(run.event, "workflow_dispatch");
  assert.equal(run.head_branch, "main");
  assert.equal(run.head_sha, workflowCommit);
  if (completed) {
    assert.equal(run.status, "completed", "Protected calibration receiver has not finished");
    assert.equal(run.conclusion, "success", "Protected calibration receiver did not succeed");
  } else {
    assert.equal(run.status, "in_progress");
  }
  assert.equal(run.display_title, title + digest);
  assert.ok(Array.isArray(approvals));
  const reviewer = approvals.filter(review => review.environments.some(environment => environment.name === "certops-adcs-lab"));
  assert.equal(reviewer.length, 1, "An explicit certops-adcs-lab approval is required");
  assert.equal(reviewer[0].state, "approved");
  assert.equal(reviewer[0].user.login, "tokentimerch");
  return Object.freeze({ runId, attempt, reviewer: "tokentimerch", manifestSha256: digest });
}

function verifyProtectedCalibrationApproval(binding, read) {
  return verifyProtectedReceiverApproval(binding, read, false, "calibration");
}

async function readPublicReceiverMetadata(route, signal) {
  const response = await fetch(CORE_API + route, {
    headers: { Accept: "application/vnd.github+json" }, redirect: "error",
    signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
  });
  assert.ok(response.ok, "Protected receiver approval could not be reread from GitHub");
  return response.json();
}

async function verifyCompletedCalibrationTransfer({ manifest, digest, runId, workflowCommit, signal },
  read = readPublicReceiverMetadata) {
  signal.throwIfAborted();
  const transfer = readCalibrationTransfer(manifest, true);
  const approval = await verifyProtectedReceiverApproval({ manifest, digest, runId, workflowCommit,
    attempt: "1", repoId: CORE_REPOSITORY_ID }, route => read(route, signal), true, "calibration");
  return { ...transfer, approval };
}

async function verifyAcmeReceiverApproval({ request, digest, runId, workflowCommit, signal }, read, completed) {
  signal.throwIfAborted();
  const approval = await verifyProtectedReceiverApproval({ manifest: request, digest, runId, workflowCommit,
    attempt: "1", repoId: CORE_REPOSITORY_ID }, route => read(route, signal), completed, "acme-store");
  signal.throwIfAborted();
  return approval;
}

function verifyProtectedAcmeReceiverApproval(binding, read) {
  return verifyAcmeReceiverApproval(binding, read, false);
}

function verifyCompletedAcmeReceiverApproval(binding, read) {
  return verifyAcmeReceiverApproval(binding, read, true);
}

function verifyControlledCalibrationRequest(permit, binding) {
  return verifyCalibrationRequest(permit, CONTROLLED_SCHEMA, binding);
}

// The salt and controller coordinates belong to the private member handoff.
function storeCalibrationControllerBindingSha256(binding) {
  const hasNativeRoles = Object.hasOwn(binding, "nativeRoleSha256");
  exact(binding, ["apiOrigin", "workspaceId", "nonce", "databaseSha256", "issuanceSignerSpkiSha256",
    ...(hasNativeRoles ? ["nativeRoleSha256"] : [])]);
  const { apiOrigin, workspaceId, nonce, databaseSha256, issuanceSignerSpkiSha256, nativeRoleSha256 } = binding;
  assert.match(workspaceId, GUID);
  assert.match(nonce, DIGEST);
  assert.match(databaseSha256, DIGEST);
  assert.match(issuanceSignerSpkiSha256, DIGEST);
  if (hasNativeRoles) assert.match(nativeRoleSha256, DIGEST);
  const origin = new URL(apiOrigin);
  assert.equal(origin.protocol, "https:");
  assert.equal(apiOrigin, origin.origin, "The calibration requires the approved bare HTTPS controller origin");
  return sha256(JSON.stringify({ schema: "certops-adcs-store-calibration-controller-binding-v1",
    apiOrigin, workspaceId, nonce, databaseSha256, issuanceSignerSpkiSha256, ...(hasNativeRoles && { nativeRoleSha256 }) }));
}

function verifyStoreCalibrationControllerBinding(permit, binding) {
  assert.equal(storeCalibrationControllerBindingSha256(binding), permit.controllerBindingSha256,
    "Controller coordinates do not match the approved calibration request");
  const { apiOrigin, workspaceId, databaseSha256, issuanceSignerSpkiSha256 } = binding;
  return Object.freeze({ apiOrigin, workspaceId, databaseSha256, issuanceSignerSpkiSha256 });
}

function verifyStoreCalibrationMedia(permit, media) {
  assert.equal(media.scope, "adcs-named-store-media-metadata");
  const preparedSource = permit.preparation.sourceCommit;
  if (media.sourceCommit !== preparedSource) {
    const productSource = isAdmittedMainCandidate(preparedSource) && admittedMainCandidate().identities.productSource;
    assert.equal(media.sourceCommit, productSource,
      "Signed media source is not the approved product source for the admitted candidate");
  }
  assert.equal(media.custodyReceiptSha256, permit.preparation.mediaReceiptSha256);
  const expected = permit.media;
  assert.equal(media.packageWorkflowCommit, expected.packageWorkflowCommit);
  assert.equal(media.launcherWorkflowCommit, expected.launcherWorkflowCommit);
  assert.equal(media.package.sha256, expected.archiveSha256);
  assert.equal(media.launcher.sha256, expected.launcherSha256);
}

module.exports = { admissionEnvelope, verifyStoreCalibrationAdmission, verifyStoreCalibrationMedia,
  verifyProtectedCalibrationApproval, verifyControlledCalibrationRequest, verifyCompletedCalibrationTransfer, readCalibrationTransfer,
  verifyProtectedAcmeReceiverApproval, verifyCompletedAcmeReceiverApproval,
  storeCalibrationControllerBindingSha256, verifyStoreCalibrationControllerBinding };
