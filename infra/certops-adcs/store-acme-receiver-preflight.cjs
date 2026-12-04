"use strict";

const assert = require("node:assert/strict");
const { readContext, verifyInputs } = require("./store-noiis-qualification-inputs.cjs");
const { verifyProtectedAcmeReceiverApproval } = require("./store-calibration-admission.cjs");
const { readAcmeStoreReceiverRequest } = require("./store-acme-receiver-request.cjs");
const { readGitHubMetadata, publicCalibrationCustodyBase64 } = require("../../scripts/certops-adcs-store-media-preflight.js");
const { verifyAcmeStoreMetadata } = require("../../scripts/certops-acme-store-media-intake.cjs");

const WORKFLOW = ".github/workflows/certops-adcs-store-private-receiver.yml";
const CORE_API = "https://api.github.com/repos/tokentimerch/tokentimer-core";
const PREFIX = "acme-store:";
const SHA256 = /^[a-f0-9]{64}$/;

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

module.exports = { verifyAcmeReceiverPreflight };
