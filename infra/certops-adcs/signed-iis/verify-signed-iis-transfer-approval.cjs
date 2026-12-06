"use strict";

const { createHash } = require("node:crypto");
const { verifySignedIisProvenance } = require("./verify-signed-iis-provenance.cjs");

const WORKFLOW = ".github/workflows/certops-adcs-signed-iis-private-receiver.yml";
const BRANCH_REF = "refs/heads/main";
const TITLE_PREFIX = "Signed IIS receiver / ";
const REPOSITORY = "tokentimerch/tokentimer-core";
const ENVIRONMENT = "certops-adcs-lab";
const REVIEWER = "tokentimerch";
const COMMIT = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function requireIis(condition, reason) {
  if (!condition) throw new Error(reason);
}

function matches(value, pattern) {
  return typeof value === "string" && value === value.trim() && pattern.test(value);
}

function buildSignedIisTransferManifest({ provenance, workflowCommit }) {
  requireIis(matches(workflowCommit, COMMIT), "Expected the reviewed IIS receiver workflow commit");
  let proof;
  try {
    proof = verifySignedIisProvenance(provenance);
  } catch {
    throw new Error("IIS preparation or signed media provenance rejected");
  }
  const { origin, media, prepareWorkflowCommit, mediaSourceCommit, observerCollector } = proof;
  requireIis(origin.receiptSha256 !== media.custodyReceiptSha256, "Expected distinct IIS preparation and media receipts");

  // The title commits to these exact bytes, including field order and encoding.
  const document = {
    schema: "certops-adcs-signed-iis-transfer-v1",
    workflowCommit,
    preparation: {
      workflowCommit: prepareWorkflowCommit,
      artifactId: origin.artifactId,
      receiptSha256: origin.receiptSha256,
      memberVmIdSha256: origin.memberVmIdSha256,
      ...(origin.memberMachineSidSha256 === undefined ? {} : { memberMachineSidSha256: origin.memberMachineSidSha256 }),
      expiresAt: origin.expiresAt,
    },
    media: {
      sourceCommit: mediaSourceCommit,
      standardIisVersion: provenance.expectedMedia.standardIisVersion,
      custodyReceiptSha256: media.custodyReceiptSha256,
      packageWorkflowCommit: media.packageWorkflowCommit,
      launcherWorkflowCommit: media.launcherWorkflowCommit,
      archiveSha256: media.package.sha256,
      launcherSha256: media.launcher.sha256,
      policySha256: media.policySha256,
    },
    ...(observerCollector === undefined ? {} : { observerCollector }),
  };
  const bytes = Buffer.from(JSON.stringify(document));
  return { bytes, sha256: hash(bytes), document };
}

async function readSignedIisTransferApproval({ manifest, digest, runId, attempt, workflowCommit, provenance }, read, completed) {
  requireIis(matches(runId, ID) && attempt === "1" && matches(digest, DIGEST),
    "Expected the first IIS receiver attempt and exact manifest digest");
  const expected = buildSignedIisTransferManifest({ provenance, workflowCommit });
  requireIis(digest === expected.sha256 && Buffer.isBuffer(manifest) && manifest.equals(expected.bytes),
    "IIS transfer manifest differs from verified provenance");

  const route = "/actions/runs/" + runId;
  let run, approvals, commit;
  try {
    [run, approvals, commit] = await Promise.all([read(route), read(route + "/approvals"), read("/commits/" + workflowCommit)]);
  } catch {
    throw new Error("IIS receiver metadata could not be read");
  }
  requireIis(commit?.sha === workflowCommit && commit.commit?.verification?.verified === true,
    "IIS receiver workflow commit is unverified");
  const repoId = provenance.expectedOrigin.repoId;
  requireIis(run && String(run.id) === runId && String(run.run_attempt) === attempt &&
    [run.repository, run.head_repository].every(repo => String(repo?.id) === repoId && repo?.full_name === REPOSITORY) &&
    [WORKFLOW, WORKFLOW + "@" + BRANCH_REF].includes(run.path) && run.event === "workflow_dispatch" &&
    run.head_branch === "main" && run.head_sha === workflowCommit &&
    run.status === (completed ? "completed" : "in_progress") && run.conclusion === (completed ? "success" : null),
  completed ? "Expected the exact successful protected IIS receiver" : "Expected the exact in-progress protected IIS receiver");
  requireIis(run.display_title === TITLE_PREFIX + digest, "IIS receiver title does not approve the exact manifest");

  // Mirror the stock first-attempt, single-environment approval check without
  // allowing the Store no-IIS workflow to approve an IIS request.
  requireIis(Array.isArray(approvals) && approvals.every(review => Array.isArray(review?.environments)),
    "IIS receiver approval metadata is invalid");
  const reviews = approvals.filter(review => review.environments.some(environment => environment?.name === ENVIRONMENT));
  requireIis(reviews.length === 1 && reviews[0].state === "approved" && reviews[0].user?.login === REVIEWER,
    "Expected one explicit certops-adcs-lab IIS approval by tokentimerch");

  const { preparation, media } = expected.document;
  return Object.freeze({
    scope: "signed-iis-transfer-approval",
    runId, attempt, reviewer: REVIEWER, manifestSha256: digest, workflowCommit,
    prepareWorkflowCommit: preparation.workflowCommit,
    mediaSourceCommit: media.sourceCommit,
    originReceiptSha256: preparation.receiptSha256,
    custodyReceiptSha256: media.custodyReceiptSha256,
  });
}

function verifySignedIisTransferApproval(binding, read) {
  return readSignedIisTransferApproval(binding, read, false);
}

function verifyCompletedSignedIisTransferApproval(binding, read) {
  return readSignedIisTransferApproval(binding, read, true);
}

module.exports = { buildSignedIisTransferManifest, verifySignedIisTransferApproval, verifyCompletedSignedIisTransferApproval,
  WORKFLOW, BRANCH_REF, TITLE_PREFIX };
