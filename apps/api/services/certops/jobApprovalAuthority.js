"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { installedVariant, normalizeMode } = require("../../config/runtime-labels");

const INDEPENDENT = "independent";
const SOLO_CONFIRMATION = "solo_confirmation";
// Workspace Job approval is off, so the requester's authority is enough for an
// appliance deployment. The switch is read again when an agent claims the job.
const WORKSPACE_POLICY = "workspace_policy";
const SELF_HOSTED_MODES = new Set(["oss", "core", "enterprise"]);
const SELF_HOSTED_DEPLOYMENTS = new Set(["", "self-hosted", "self_hosted", "selfhosted"]);

function normalize(value) {
  return String(value ?? "").trim().toLowerCase();
}

function allowsInstalledComposition() {
  const manifests = new Set([
    path.resolve(__dirname, "../../../../compatibility.manifest.json"),
    path.resolve("compatibility.manifest.json"),
  ]);
  for (const filename of manifests) {
    let composed = false;
    try {
      JSON.parse(fs.readFileSync(filename, "utf8"));
      composed = true;
      const packagePath = path.join(path.dirname(filename), "package.json");
      const packageName = JSON.parse(fs.readFileSync(packagePath, "utf8")).name;
      if (packageName !== "@tokentimer/enterprise") return false;
    } catch (error) {
      if (composed || error?.code !== "ENOENT") return false;
    }
  }
  return true;
}

function getJobApprovalMode(env = process.env) {
  if (normalize(env.CERTOPS_DISABLE_JOB_APPROVALS) !== "true" ||
      !SELF_HOSTED_DEPLOYMENTS.has(normalize(env.TT_DEPLOYMENT)) ||
      !allowsInstalledComposition()) {
    return INDEPENDENT;
  }
  const modes = [env.TT_MODE, env.TT_VARIANT, installedVariant(), normalizeMode(env)]
    .map(normalize).filter(Boolean);
  return modes.every(mode => SELF_HOSTED_MODES.has(mode)) ? SOLO_CONFIRMATION : INDEPENDENT;
}

function isSoloConfirmationEnabled(env) {
  return getJobApprovalMode(env) === SOLO_CONFIRMATION;
}

function isSoloConfirmationEligible(job) {
  const payload = job.payload;
  return !job.requestedViaAutomationToken && !job.requestedByConnectionId && !job.requestedByApiTokenId &&
    ["api", "automation", "control-plane"].includes(job.source) &&
    !["protocol_smoke", "cleanup-from-store", "reconcile-from-store", "execute-deployment-destination", "revoke-from-issuer"].includes(job.operation) &&
    !payload?.distributionPolicyApproval && !payload?.materialDeployment &&
    !payload?.distributionRollout?.bindings?.some(
      binding => binding.activationPolicy?.requiresApproval || binding.activationPolicy?.disruptive,
    );
}

async function loadSoloApprovalPolicy(client, workspaceId, { lock = false } = {}) {
  const { rows: [workspace] } = await client.query(
    `SELECT certops_manual_rollout_revision FROM workspaces
      WHERE id = $1 AND certops_require_approval_always = false${lock ? " FOR SHARE" : ""}`,
    [workspaceId],
  );
  return workspace ? String(workspace.certops_manual_rollout_revision) : null;
}

async function isLatestSoloRollout(client, job) {
  const rollout = job.payload?.distributionRollout;
  if (!rollout || rollout.verificationOnly) return true;
  const result = await client.query(
    `SELECT 1 FROM certops_distribution_groups
      WHERE workspace_id = $1 AND id = $2 AND latest_material_version_id = $3`,
    [job.workspaceId, rollout.groupId, rollout.materialVersionId],
  );
  return result.rowCount > 0;
}

// An appliance deployment needs a second person, or the workspace policy.
function hasDestinationExecutionAuthority(job) {
  if (!job.approved_by_user_id || !job.requested_by_user_id) return false;
  const samePerson = String(job.approved_by_user_id) === String(job.requested_by_user_id);
  return job.approval_authority === WORKSPACE_POLICY ? samePerson : !samePerson;
}

function isRecordedApprovalAuthorityCurrent(job, env) {
  if (job.approval_authority == null) {
    return job.requested_by_user_id == null ||
      String(job.requested_by_user_id) !== String(job.approved_by_user_id);
  }
  if (job.approval_authority === WORKSPACE_POLICY) return job.approved_by_user_id != null;
  return job.approval_authority === SOLO_CONFIRMATION && job.approved_by_user_id != null &&
    isSoloConfirmationEnabled(env);
}

function assertReviewedDistributionBindings(expected, bindings) {
  const current = new Map(bindings.map(binding => [String(binding.id), String(binding.authorization_revision)]));
  if (Array.isArray(expected) && expected.length === current.size) {
    const reviewed = new Map(expected.map(binding => [String(binding?.bindingId), String(binding?.authorizationRevision)]));
    if (reviewed.size === current.size &&
        [...current].every(([id, revision]) => reviewed.get(id) === revision)) return;
  }
  const error = new Error("Distribution destinations changed. Review the current destinations before confirming.");
  error.code = "CERTOPS_DISTRIBUTION_AUTHORIZATION_STALE";
  error.statusCode = 409;
  throw error;
}

async function hasActiveJobApprover(client, workspaceId, userId, { lock = false } = {}) {
  if (userId == null) return false;
  const result = await client.query(
    `SELECT 1 FROM workspaces w
      WHERE w.id = $1 AND (w.created_by = $2 OR EXISTS (
        SELECT 1 FROM workspace_memberships m
         WHERE m.workspace_id = w.id AND m.user_id = $2
           AND m.role IN ('admin', 'workspace_manager')
      ))${lock ? " FOR SHARE OF w" : ""}`,
    [workspaceId, userId],
  );
  return result.rowCount > 0;
}

module.exports = {
  INDEPENDENT,
  SOLO_CONFIRMATION,
  WORKSPACE_POLICY,
  hasDestinationExecutionAuthority,
  assertReviewedDistributionBindings,
  getJobApprovalMode,
  hasActiveJobApprover,
  isRecordedApprovalAuthorityCurrent,
  isSoloConfirmationEligible,
  isSoloConfirmationEnabled,
  isLatestSoloRollout,
  loadSoloApprovalPolicy,
};
