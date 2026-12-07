"use strict";

const assert = require("node:assert/strict");
const { readContext, verifyInputs } = require("./store-noiis-qualification-inputs.cjs");
const { verifyProtectedAcmeReceiverApproval } = require("./store-calibration-admission.cjs");
const { readAcmeStoreReceiverRequest } = require("./store-acme-receiver-request.cjs");
const { readGitHubMetadata, publicCalibrationCustodyBase64 } = require("../../scripts/certops-adcs-store-media-preflight.js");
const { verifyAcmeStoreMetadata } = require("../../scripts/certops-acme-store-media-intake.cjs");
const { createHash } = require("node:crypto");

const WORKFLOW = ".github/workflows/certops-adcs-store-private-receiver.yml";
const CORE_API = "https://api.github.com/repos/tokentimerch/tokentimer-core";
const PREFIX = "acme-store:";
const SHA256 = /^[a-f0-9]{64}$/;
const SHA = /^[a-f0-9]{40}$/;
const ID = /^[1-9][0-9]{0,15}$/;

function base64(value, maximum) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(maximum / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= maximum && bytes.toString("base64") === value);
  return bytes;
}

function readAcmeDispatch(env) {
  const { STORE_CALIBRATION_TRANSFER_BUNDLE: value, STORE_CALIBRATION_MANIFEST_SHA256: digest, ...stock } = env;
  assert.ok(typeof value === "string" && value.startsWith(PREFIX) && value.length <= 48000, "Exact ACME receiver input required");
  assert.match(digest, SHA256);
  assert.equal(stock.GITHUB_RUN_ATTEMPT, "1");
  assert.ok(!stock.STORE_COLLECTOR_REVIEW && !stock.STORE_NATIVE_REVIEW_RECEIPT && !stock.STORE_NATIVE_REVIEW_SIGNATURE,
    "Other receiver review scopes cannot authorize ACME");
  const context = readContext(stock, WORKFLOW);
  const bundle = JSON.parse(value.slice(PREFIX.length));
  assert.deepEqual(Object.keys(bundle).sort(), ["custodyReceiptBase64", "requestBase64"]);
  const request = base64(bundle.requestBase64, 32768);
  const custody = base64(bundle.custodyReceiptBase64, 16384);
  return { context, stock, digest, request, custody };
}

function prepareAcmeReceiverDispatch({ requestBytes, custodyBytes, prepared, reviewedWorkflowSha, prepareWorkflowSha,
  registrationArtifactId, preparationArtifactId, now = Date.now() }) {
  for (const commit of [reviewedWorkflowSha, prepareWorkflowSha, prepared.mediaSource]) assert.match(commit, SHA);
  for (const id of [registrationArtifactId, preparationArtifactId, prepared.prepareRunId]) assert.match(id, ID);
  assert.notEqual(registrationArtifactId, preparationArtifactId);
  assert.equal(prepared.prepareAttempt, "1");
  const digest = createHash("sha256").update(requestBytes).digest("hex");
  const request = readAcmeStoreReceiverRequest(requestBytes, digest, prepared, now);
  assert.ok(request.retention, "The native ACME pilot needs original private bootstrap retention");
  const custodyReceiptBase64 = publicCalibrationCustodyBase64(custodyBytes, prepared.custodyDigest, now);
  const bundle = PREFIX + JSON.stringify({ requestBase64: requestBytes.toString("base64"), custodyReceiptBase64 });
  assert.ok(bundle.length <= 48000);
  return Object.freeze({ workflow: WORKFLOW.slice(WORKFLOW.lastIndexOf("/") + 1), ref: "main", inputs: Object.freeze({
    reviewed_workflow_sha: reviewedWorkflowSha, prepare_workflow_sha: prepareWorkflowSha,
    prepare_run_id: prepared.prepareRunId, prepare_attempt: prepared.prepareAttempt,
    registration_artifact_id: registrationArtifactId, preparation_artifact_id: preparationArtifactId,
    media_source_sha: prepared.mediaSource, media_receipt_sha256: prepared.custodyDigest,
    calibration_transfer_bundle: bundle, calibration_manifest_sha256: digest,
  }) });
}

async function verifyAcmeReceiverPreflight(env, { read, readMedia, verifyPreparation = verifyInputs, signal, clock = Date.now }) {
  signal.throwIfAborted();
  const input = readAcmeDispatch(env);
  publicCalibrationCustodyBase64(input.custody, input.context.custodyDigest, clock());
  const approval = await verifyProtectedAcmeReceiverApproval({ request: input.request, digest: input.digest,
    runId: env.GITHUB_RUN_ID, workflowCommit: input.context.workflowSha, signal }, read);
  const { prepared, registration } = await verifyPreparation(input.stock, WORKFLOW, "standard");
  signal.throwIfAborted();
  const request = readAcmeStoreReceiverRequest(input.request, input.digest, prepared, clock());
  const media = verifyAcmeStoreMetadata(input.custody, { ...request.custody, read: readMedia, now: clock() });
  assert.equal(media.issuerSha256, request.custody.publisherIssuerSha256);
  signal.throwIfAborted();
  return { approval, stage: "member-python-bootstrap", qualified: false,
    runtimeBinding: { approval, request, requestBase64: input.request.toString("base64"),
      registration, prepared, workflowCommit: input.context.workflowSha } };
}

async function main(env, mode) {
  assert.ok(mode === undefined || mode === "--runtime-binding");
  const signal = AbortSignal.timeout(120000);
  const read = async (route, live) => {
    const response = await fetch(CORE_API + route, { redirect: "error",
      signal: AbortSignal.any([live, AbortSignal.timeout(30000)]), headers: {
        Authorization: "Bearer " + env.GH_TOKEN, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
      } });
    assert.ok(response.ok);
    return response.json();
  };
  const proof = await verifyAcmeReceiverPreflight(env, { signal, read, readMedia: readGitHubMetadata });
  if (mode === "--runtime-binding") {
    process.stdout.write(JSON.stringify(proof.runtimeBinding) + "\n");
    return;
  }
  // The approved CPython profile is verified offline. Admission still needs
  // the retained archive and executable readback from the original member.
  assert.equal(proof.stage, "member-python-bootstrap");
  console.error("CERTOPS_ACME_RECEIVER_BLOCKED=member-python-bootstrap");
  process.exitCode = 1;
}

if (require.main === module) main(process.env, process.argv[2]).catch(() => {
  console.error("CERTOPS_ACME_RECEIVER_INPUTS_REJECTED");
  process.exitCode = 1;
});

module.exports = { prepareAcmeReceiverDispatch, verifyAcmeReceiverPreflight };
