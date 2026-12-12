"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const artifactZip = require("../../../scripts/certops-artifact-zip.cjs");
const { publicCalibrationCustodyBase64, readGitHubMetadata } = require("../../../scripts/certops-adcs-store-media-preflight.js");
const { WORKFLOW } = require("./verify-signed-iis-transfer-approval.cjs");
const { IIS_OBSERVER_ARTIFACT_ID, IIS_OBSERVER_ARCHIVE_LIMIT } = require("./verify-signed-iis-observer-collector.cjs");
const { readSignedIisReceiverOrigin, verifySignedIisReceiverAdmission } = require("./verify-signed-iis-receiver.cjs");

const REPO = "tokentimerch/tokentimer-core";
const COMMIT = /^[a-f0-9]{40}$/;
const SHA = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}\+00:00$/;
const hash = value => createHash("sha256").update(value).digest("hex");

function exact(object, fields) {
  assert.ok(object && typeof object === "object" && !Array.isArray(object));
  assert.deepEqual(Object.keys(object).sort(), fields.sort());
}

function decode(value, bound) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= 4 * Math.ceil(bound / 3));
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= bound && bytes.toString("base64") === value);
  return bytes;
}

function inputs(env, now) {
  const { GITHUB_REPOSITORY_ID: repoId, GITHUB_RUN_ID: runId, GITHUB_RUN_ATTEMPT: attempt,
    GITHUB_SHA: workflowCommit, IIS_MANIFEST_SHA256: digest, AZURE_SUBSCRIPTION_ID: subscriptionId } = env;
  assert.ok(env.GITHUB_REPOSITORY === REPO && env.GITHUB_EVENT_NAME === "workflow_dispatch" &&
    env.GITHUB_REF === "refs/heads/main" && env.GITHUB_WORKFLOW_REF === REPO + "/" + WORKFLOW + "@refs/heads/main" &&
    workflowCommit === env.GITHUB_WORKFLOW_SHA && workflowCommit === env.IIS_REVIEWED_WORKFLOW_SHA && attempt === "1");
  assert.match(workflowCommit, COMMIT);
  assert.match(repoId, ID);
  assert.match(runId, ID);
  assert.match(digest, SHA);
  assert.match(subscriptionId, GUID);
  return { ...readPublicRequest(decode(env.IIS_REQUEST_BASE64, 32768), digest, now),
    expectedOriginRepoId: repoId, runId, attempt, workflowCommit, subscriptionId };
}

function readPublicRequest(raw, digest, now) {
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= 32768);
  const request = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  assert.ok(raw.equals(Buffer.from(JSON.stringify(request))));
  const includesObserver = Object.hasOwn(request, "observerCollectorProofBase64");
  exact(request, ["manifestBase64", "custodyReceiptBase64", "origin", "media",
    ...(includesObserver ? ["observerCollectorProofBase64"] : [])]);
  const { origin, media } = request;
  exact(origin, ["prepareSha", "runId", "attempt", "handoff", "resourceGroupSha256", "cleanupProofSha256",
    "caVmIdSha256", "memberVmIdSha256", "location", "createdAt", "expiresAt"]);
  assert.match(origin.prepareSha, COMMIT);
  for (const value of [origin.runId, origin.attempt]) assert.match(value, ID);
  for (const value of [origin.resourceGroupSha256, origin.cleanupProofSha256, origin.caVmIdSha256, origin.memberVmIdSha256]) {
    assert.match(value, SHA);
  }
  const handoff = /^([a-f0-9]{64}):([1-9][0-9]{0,15}):([a-f0-9]{64})$/.exec(origin.handoff);
  assert.ok(handoff && /^[a-z0-9]+$/.test(origin.location));
  for (const value of [origin.createdAt, origin.expiresAt]) assert.match(value, UTC);
  exact(media, ["receiptSha256", "expectedSource", "expectedWorkflow", "expectedLauncherWorkflow", "standardIisVersion"]);
  for (const value of [media.expectedSource, media.expectedWorkflow, media.expectedLauncherWorkflow]) assert.match(value, COMMIT);
  assert.match(media.standardIisVersion, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  const manifest = decode(request.manifestBase64, 8192);
  assert.equal(hash(manifest), digest);
  const custodyReceipt = decode(request.custodyReceiptBase64, 8192);
  publicCalibrationCustodyBase64(custodyReceipt, media.receiptSha256, now);
  const observerProof = includesObserver ? decode(request.observerCollectorProofBase64, 4096) : undefined;
  return { manifest, digest, custodyReceipt, observerProof, expectedOrigin: origin, expectedMedia: media, artifactId: handoff[2] };
}

function prepareSignedIisReceiverDispatch({ provenance, reviewedWorkflowSha, now = Date.now() }) {
  const { buildSignedIisTransferManifest } = require("./verify-signed-iis-transfer-approval.cjs");
  assert.match(reviewedWorkflowSha, COMMIT);
  const manifest = buildSignedIisTransferManifest({ provenance: { ...provenance, now }, workflowCommit: reviewedWorkflowSha });
  assert.ok(manifest.document.observerCollector && manifest.document.preparation.memberMachineSidSha256,
    "The native IIS pilot needs the original collector and domain member identity");
  const { repoId, ...origin } = provenance.expectedOrigin;
  assert.match(repoId, ID);
  const requestBytes = Buffer.from(JSON.stringify({ origin, media: provenance.expectedMedia,
    manifestBase64: manifest.bytes.toString("base64"),
    custodyReceiptBase64: provenance.custodyReceipt.toString("base64"),
    observerCollectorProofBase64: provenance.observerCollector.windowsProof.toString("base64") }));
  readPublicRequest(requestBytes, manifest.sha256, now);
  return Object.freeze({ workflow: path.posix.basename(WORKFLOW), ref: "main", inputs: Object.freeze({
    reviewed_workflow_sha: reviewedWorkflowSha, manifest_sha256: manifest.sha256,
    request_base64: requestBytes.toString("base64"),
  }) });
}

async function openSignedIisReceiver(env, { read, download, readArm }, clock = Date.now) {
  const { subscriptionId, custodyReceipt, expectedOrigin, expectedOriginRepoId, expectedMedia, artifactId, observerProof, ...run } = inputs(env, clock());
  const reads = new Map();
  const github = route => {
    const id = route.replace(/^\//, "");
    if (!reads.has(id)) reads.set(id, read(id));
    return reads.get(id);
  };
  const artifact = github("actions/artifacts/" + artifactId);
  const originArchive = await download(artifactId, artifact, 64 << 10);
  const provenance = { originArchive, custodyReceipt,
    expectedOrigin: { ...expectedOrigin, repoId: expectedOriginRepoId }, expectedMedia, read: github };
  if (observerProof !== undefined) {
    const collector = github("actions/artifacts/" + IIS_OBSERVER_ARTIFACT_ID);
    const zip = await download(IIS_OBSERVER_ARTIFACT_ID, collector, IIS_OBSERVER_ARCHIVE_LIMIT);
    provenance.observerCollector = { zip, windowsProof: observerProof };
  }
  const { approval } = await verifySignedIisReceiverAdmission({
    binding: { ...run, provenance }, subscriptionId, armOrigin: origin => readArm(subscriptionId, origin),
  }, github, clock);
  return readSignedIisReceiverOrigin(approval, provenance, clock());
}

function readOriginalArm(subscription, origin) {
  const group = "tt-certops-" + origin.runId + "-" + origin.attempt;
  const groupId = "/subscriptions/" + subscription + "/resourceGroups/" + group;
  assert.equal(hash(groupId), origin.resourceGroupSha256);
  execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "../login-oidc.ps1")],
    { stdio: "ignore", timeout: 180000 });
  const readJson = args => JSON.parse(execFileSync("az", [...args, "--subscription", subscription,
    "--only-show-errors", "--output", "json"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30000, maxBuffer: 256 << 10 }));
  const vm = name => readJson(["vm", "show", "--ids", groupId + "/providers/Microsoft.Compute/virtualMachines/" + name]);
  return { group: readJson(["group", "show", "--name", group]), ca: vm("domain-ca"), member: vm("windows-agent") };
}

if (require.main === module) {
  openSignedIisReceiver(process.env, {
    read: readGitHubMetadata,
    download: (id, artifact, limit) => artifactZip.download(REPO, id, artifact, process.env.GH_TOKEN, limit),
    readArm: readOriginalArm,
  }).then(receipt => {
    fs.mkdirSync("qualification-results", { recursive: true });
    fs.writeFileSync("qualification-results/signed-iis-receiver-origin.json", JSON.stringify(receipt), { flag: "wx" });
  }).catch(() => {
    process.stderr.write("Protected signed IIS receiver origin refused\n");
    process.exitCode = 1;
  });
}

module.exports = { openSignedIisReceiver, prepareSignedIisReceiverDispatch };
