"use strict";

// Public control-plane metadata only. All entrypoints require a transaction-
// owned client from the caller; never connect to Vault or accept bundle bytes.
const crypto = require("node:crypto");
const contract = require("../../../../packages/contracts/certops/validate-material-distribution.cjs");
const { canonicalizeJobPayload } = require("../../../../packages/contracts/certops/canonical-json.cjs");
const { assertNoPrivateKeyMaterial, containsGenericSecretMaterial } = require("../../utils/secretMaterial");
const { parsePublicCertificateMaterial } = require("./parser");
const { linkReconciledCertificateToken } = require("./inventory");
const { isObservedCertificateCompromised } = require("./certificateSecurity");
const { providerOf, validProviderVersion, versionOf } = require("../../../../packages/contracts/certops/material-provider.cjs");
const PUBLIC_FAILURE_CODES=new Set(["material_auth_denied","material_auth_unavailable","material_version_unavailable",
  "material_publication_uncertain","material_cas_conflict","material_store_unavailable","material_store_config_invalid",
  "material_provider_mismatch","material_bundle_invalid","material_fingerprint_mismatch","material_stale_generation",
  "material_binding_uncertain","material_binding_locked","material_binding_policy_denied","material_destination_denied",
  "material_probe_identity_mismatch","material_lease_unavailable","material_install_failed","material_reload_failed",
  "material_service_verification_failed","material_windows_policy_denied","material_windows_preflight_failed","material_windows_algorithm_unsupported",
  "material_windows_import_failed","material_windows_activation_failed","material_windows_wildcard_conflict",
  "material_windows_binding_inventory_unavailable","material_windows_commit_failed",
  "material_windows_verify_failed","material_windows_binding_mismatch","material_windows_deployment_failed",
  "material_bundle_too_large","material_response_invalid","material_response_too_large","material_probe_config_invalid",
  "material_drift_detected","material_reconciliation_mismatch"]);
function publicFailureCode(message,status){return PUBLIC_FAILURE_CODES.has(message)?message:`agent_result_${status}`;}


function fail(code, statusCode = 409) {
  const error = new Error(code);
  error.code = code;
  error.statusCode = statusCode;
  throw error;
}

function validateDistributionContract(name, value) {
  assertNoPrivateKeyMaterial(value);
  if (containsGenericSecretMaterial(value) || !contract.validate(name, value)) fail("CERTOPS_MATERIAL_CONTRACT_INVALID", 422);
  return value;
}

function normalizeDistributionId(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)) {
    fail("CERTOPS_MATERIAL_CONTRACT_INVALID", 422);
  }
  return value.toLowerCase();
}

function hashIntent(value) {
  return crypto.createHash("sha256").update(canonicalizeJobPayload(value)).digest("hex");
}

function enqueueDistributionEvent(client, workspaceId, eventType, dedupeKey, payload) {
  return require("./outbox").enqueueOutboxEvent({ client,workspaceId,eventType,dedupeKey,payload });
}

async function lockGroup(client, workspaceId, groupId, { allowInactive = false, forClaim = false } = {}) {
  groupId = normalizeDistributionId(groupId);
  const group = (await client.query(`SELECT g.*, p.ended_at FROM certops_distribution_groups g
    JOIN certops_management_periods p ON p.workspace_id=g.workspace_id AND p.id=g.management_period_id
    WHERE g.workspace_id=$1 AND g.id=$2 FOR UPDATE OF g,p${forClaim ? " SKIP LOCKED" : ""}`, [workspaceId, groupId])).rows[0];
  if (!group && forClaim) {
    // Dispatch already owns a job and a shared period lock. Never wait for a
    // group editor or another claim to upgrade that period: yield this job and
    // retry on the next poll. The unlocked probe only distinguishes contention
    // from absence; authorization below always uses the successfully locked row.
    const existing = await client.query(`SELECT 1 FROM certops_distribution_groups g
      JOIN certops_management_periods p ON p.workspace_id=g.workspace_id AND p.id=g.management_period_id
      WHERE g.workspace_id=$1 AND g.id=$2`, [workspaceId, groupId]);
    if (existing.rowCount) fail("CERTOPS_DISTRIBUTION_BUSY");
  }
  if (!group) fail("CERTOPS_DISTRIBUTION_NOT_FOUND", 404);
  if (!allowInactive && (group.state !== "active" || group.ended_at)) fail("CERTOPS_DISTRIBUTION_INACTIVE");
  return group;
}

async function resolveDistributionJobDefaults({ client, workspaceId, operation, subjectId, payload, assignedAgentId, jobId, forClaim = false, forRetry = false }) {
  const intent = validateDistributionContract(payload.publication ? "publication" : "materialDeployment", payload.publication || payload.materialDeployment);
  const group = await lockGroup(client, workspaceId, intent.groupId, { forClaim });
  if (providerOf(intent) !== (group.material_store_provider || "vault-kv2")) fail("CERTOPS_MATERIAL_PROVIDER_MISMATCH");
  // Manual renewals may omit routing. Publication always belongs to this
  // group's issuer; an explicitly different agent remains forbidden.
  if (payload.publication && !assignedAgentId) assignedAgentId = group.issuer_agent_id;
  if (!assignedAgentId || group.managed_certificate_id !== subjectId || group.material_store_ref !== intent.materialStoreRef) fail("CERTOPS_MATERIAL_ASSIGNMENT_REQUIRED", 422);
  let rolloutApprovalAuthority = null;
  if (payload.publication) {
    if (!["issue", "renew"].includes(operation) || group.issuer_agent_id !== assignedAgentId ||
      group.management_period_id !== intent.managementPeriodId || group.issuance_profile_ref !== intent.issuanceProfileRef ||
      group.profile_revision !== intent.profileRevision) fail("CERTOPS_PUBLICATION_INTENT_MISMATCH");
    if (jobId && !(await client.query(`SELECT 1 FROM certops_material_versions WHERE workspace_id=$1
      AND group_id=$2 AND id=$3 AND publishing_job_id=$4 AND state IN ('allocated','staged','published','orphaned_unknown_effect')`,
    [workspaceId,group.id,intent.materialVersionId,jobId])).rowCount) fail("CERTOPS_PUBLICATION_INTENT_MISMATCH");
  } else {
    await assertDeployableVersion(client, workspaceId, intent.groupId, intent.materialVersionId, { verificationOnly: intent.verificationOnly === true });
    const binding = (await client.query(`SELECT d.*,r.generation,r.material_version_id,v.provider_version,v.provider_version_ref,v.fingerprint_sha256,
      r.verification_only,r.approval_job_id,s.desired_generation,b.state AS binding_state,b.authorization_revision AS current_revision,r.state AS rollout_state,a.platform AS agent_platform
      FROM certops_consumer_deployments d JOIN certops_distribution_rollouts r ON r.workspace_id=d.workspace_id AND r.id=d.rollout_id
      JOIN certops_material_versions v ON v.workspace_id=r.workspace_id AND v.id=r.material_version_id
      JOIN certops_consumer_current_state s ON s.workspace_id=d.workspace_id AND s.binding_id=d.binding_id
      JOIN certops_consumer_bindings b ON b.workspace_id=d.workspace_id AND b.id=d.binding_id
      JOIN certops_agents a ON a.workspace_id=d.workspace_id AND a.id=d.assigned_agent_id
      WHERE d.workspace_id=$1 AND d.group_id=$2 AND d.rollout_id=$3 AND d.binding_id=$4 FOR UPDATE OF d`,
    [workspaceId, group.id, intent.rolloutId, intent.bindingId])).rows[0];
    const validRolloutState = binding && (["pending", "deploying"].includes(binding.rollout_state) ||
      forRetry && (binding.rollout_state === "paused" || binding.rollout_state === "degraded" && !binding.verification_only));
    if (!validRolloutState || jobId && (intent.preparationOnly === true ? binding.staging_job_id : binding.job_id) !== jobId || operation !== "deploy-from-store" || binding.assigned_agent_id !== assignedAgentId ||
      (intent.verificationOnly === true) !== binding.verification_only || binding.binding_state !== "active" || binding.current_revision !== intent.authorizationRevision ||
      Number(binding.generation) !== intent.generation || Number(binding.desired_generation) !== intent.generation ||
      binding.material_version_id !== intent.materialVersionId || versionOf(binding) !== intent.providerVersion ||
      binding.fingerprint_sha256 !== intent.fingerprintSha256 || binding.deployment_profile_ref !== intent.deploymentProfileRef ||
      binding.profile_revision !== intent.profileRevision || binding.verification_policy !== intent.verificationPolicy || (binding.connector || null) !== (intent.connector || null)) fail("CERTOPS_DEPLOYMENT_INTENT_MISMATCH");
    if (binding.connector === "windows-material-store-only-v1" &&
      (binding.agent_platform !== "win32" || intent.verificationPolicy !== "installed" || intent.preparationOnly === true))
      fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH", 422);
    rolloutApprovalAuthority = await require("./distributionLifecycle").assertAutomaticRolloutAuthorized(client,workspaceId,group,binding.approval_job_id);
    if(hashIntent({policy:binding.activation_policy || null})!==hashIntent({policy:intent.activationPolicy || null}))fail("CERTOPS_DEPLOYMENT_ACTIVATION_POLICY_MISMATCH");
    if (intent.preparationOnly === true && (binding.verification_only || binding.activation_policy?.independentStaging !== true || binding.agent_platform === "win32"))
      fail("CERTOPS_DEPLOYMENT_STAGING_UNSUPPORTED");
    if(!binding.verification_only && binding.activation_policy) {
      const maintenance=require("./distributionMaintenance");
      // A retry may queue before resume or before the next window. Dispatch
      // still requires a deployable rollout state and an open window.
      if(!maintenance.supportedActivation(binding.activation_policy,binding.verification_policy,binding.agent_platform || "linux",binding.connector) ||
        (!forRetry && intent.preparationOnly !== true && !maintenance.activationDecision(binding.activation_policy).allowed) ||
        binding.activation_policy.validUntil && Date.parse(binding.activation_policy.validUntil) <= Date.now()) fail("CERTOPS_DEPLOYMENT_OUTSIDE_MAINTENANCE");
    }
  }
  return {
    autoAssignedAgentId: assignedAgentId,
    ...(rolloutApprovalAuthority ? { rolloutApprovalAuthority } : {}),
  };
}

async function createGroupForSource({ client, workspaceId, certificateId, issuerAgentId, materialStoreRef, issuanceProfileRef, profileRevision, type = "vault-kv2", groupId = crypto.randomUUID() }) {
  const period = (await client.query(`SELECT id FROM certops_management_periods WHERE workspace_id=$1
    AND managed_certificate_id=$2 AND ended_at IS NULL FOR UPDATE`, [workspaceId, certificateId])).rows[0];
  if (!period) fail("CERTOPS_DISTRIBUTION_PERIOD_REQUIRED");
  await client.query(`INSERT INTO certops_distribution_groups(id,workspace_id,managed_certificate_id,management_period_id,
    issuer_agent_id,material_store_ref,issuance_profile_ref,profile_revision,material_store_provider) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
    ON CONFLICT(workspace_id,managed_certificate_id,management_period_id) DO NOTHING`,
  [groupId, workspaceId, certificateId, period.id, issuerAgentId, materialStoreRef, issuanceProfileRef, profileRevision, type]);
  return (await client.query(`SELECT * FROM certops_distribution_groups WHERE workspace_id=$1 AND managed_certificate_id=$2 AND management_period_id=$3`,
  [workspaceId, certificateId, period.id])).rows[0];
}

async function allocateMaterialVersion({ client, workspaceId, groupId, job }) {
  const intent = validateDistributionContract("publication", job.payload.publication);
  const group = await lockGroup(client, workspaceId, groupId);
  if (providerOf(intent) !== (group.material_store_provider || "vault-kv2")) fail("CERTOPS_MATERIAL_PROVIDER_MISMATCH");
  if (group.id !== intent.groupId || group.management_period_id !== intent.managementPeriodId ||
    group.material_store_ref !== intent.materialStoreRef || group.issuance_profile_ref !== intent.issuanceProfileRef ||
    group.profile_revision !== intent.profileRevision || group.issuer_agent_id !== job.assigned_agent_id ||
    group.managed_certificate_id !== job.subject_id || !["issue", "renew"].includes(job.operation)) fail("CERTOPS_PUBLICATION_INTENT_MISMATCH");
  // Group lock serializes competing issuers; a pending publication never
  // authorizes a fresh ACME order merely because a report was lost.
  if (await hasUnresolvedPublication({ client, workspaceId, groupId, excludingJobId: job.id })) {
    fail("CERTOPS_PUBLICATION_UNRESOLVED");
  }
  await client.query(`INSERT INTO certops_material_versions(id,workspace_id,group_id,management_period_id,
    publishing_job_id,profile_revision) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (workspace_id,publishing_job_id) DO NOTHING`,
  [intent.materialVersionId, workspaceId, groupId, intent.managementPeriodId, job.id, intent.profileRevision]);
}

async function hasUnresolvedPublication({
  client, workspaceId, groupId, excludingJobId = null, ignoreExpiredOperatorApprovals = false,
}) {
  const pending = await client.query(`SELECT v.id FROM certops_material_versions v
    WHERE v.workspace_id=$1 AND v.group_id=$2 AND v.state IN ('allocated','staged','orphaned_unknown_effect')
      AND ($3::uuid IS NULL OR v.publishing_job_id<>$3::uuid)
      AND (NOT $4::boolean OR NOT (v.state='allocated' AND v.publishing_claim_id IS NULL AND EXISTS (
        SELECT 1 FROM certificate_jobs j
        JOIN operator_action_requests r ON r.workspace_id=j.workspace_id AND r.job_id=j.id
        WHERE j.workspace_id=v.workspace_id AND j.id=v.publishing_job_id AND j.status='pending_approval'
          AND j.attempt_count=0 AND j.claim_id IS NULL AND j.claimed_by_agent_id IS NULL AND j.started_at IS NULL
          AND j.lease_expires_at IS NULL AND j.lease_renewed_at IS NULL
          AND r.state_override IS NULL AND r.approval_expires_at <= NOW()
      ))) LIMIT 1`, [workspaceId, groupId, excludingJobId, ignoreExpiredOperatorApprovals]);
  return pending.rowCount > 0;
}

// Called only inside the existing claim/nonce/result transaction, while its
// job row is locked. A receipt is not a generic external-executor event.
async function acceptPublicationReceipt({ client, workspaceId, agentId, job, receipt, certificatePem }) {
  validateDistributionContract("publicationReceipt", receipt);
  const intent = validateDistributionContract("publication", job.payload.publication);
  const group = await lockGroup(client, workspaceId, intent.groupId);
  const provider = group.material_store_provider || "vault-kv2";
  if (providerOf(intent) !== provider || providerOf(receipt) !== provider || !validProviderVersion(provider, receipt.providerVersion)) fail("CERTOPS_MATERIAL_PROVIDER_MISMATCH");
  const current = (await client.query(`SELECT * FROM certops_material_versions
    WHERE workspace_id=$1 AND group_id=$2 AND id=$3 FOR UPDATE`, [workspaceId, group.id, intent.materialVersionId])).rows[0];
  if (!current || receipt.workspaceId !== workspaceId || receipt.groupId !== group.id ||
    receipt.materialVersionId !== current.id || receipt.materialStoreRef !== group.material_store_ref ||
    current.publishing_job_id !== job.id || job.claimed_by_agent_id !== agentId ||
    job.assigned_agent_id !== group.issuer_agent_id || agentId !== group.issuer_agent_id ||
    job.management_period_id !== group.management_period_id || intent.managementPeriodId !== group.management_period_id ||
    current.profile_revision !== group.profile_revision || intent.profileRevision !== group.profile_revision) fail("CERTOPS_PUBLICATION_RECEIPT_MISMATCH");
  const lease = await client.query(`SELECT 1 FROM certificate_jobs WHERE workspace_id=$1 AND id=$2
    AND claim_id=$3 AND lease_expires_at>clock_timestamp()`, [workspaceId, job.id, job.claim_id]);
  if (!lease.rowCount) fail("CERTOPS_PUBLICATION_CLAIM_EXPIRED");
  assertNoPrivateKeyMaterial(certificatePem);
  const certificates = parsePublicCertificateMaterial(certificatePem);
  const leaf = certificates[0];
  if (!leaf || leaf.fingerprintSha256 !== receipt.fingerprintSha256 ||
    new Date(leaf.notAfter).toISOString() !== receipt.validTo || Date.parse(receipt.validTo) <= Date.now()) fail("CERTOPS_PUBLICATION_CERTIFICATE_MISMATCH", 422);
  const approvedSans = [...(job.payload.sans || [])].sort();
  if (JSON.stringify([...leaf.subjectAltNames].sort()) !== JSON.stringify(approvedSans)) fail("CERTOPS_PUBLICATION_SAN_MISMATCH", 422);
  if (current.state === "published") {
    if (current.fingerprint_sha256 !== receipt.fingerprintSha256 || versionOf(current) !== receipt.providerVersion ||
      current.publishing_claim_id !== job.claim_id) fail("CERTOPS_PUBLICATION_CONFLICT");
    return { duplicate: true, materialVersionId: current.id };
  }
  // Existing identity triggers establish the new immutable fingerprint,
  // management association and history; never rewrite a previous identity.
  await client.query(`UPDATE managed_certificates SET status='active', certificate_pem=$3,
    fingerprint_sha256=$4, not_after=$5, not_before=$6, issuer=$7, subject=$8, serial_number=$9,
    subject_alt_names=$10, key_mode='vault-managed', key_reference=$11,
    identity_observed_at=clock_timestamp(), updated_at=clock_timestamp()
    WHERE workspace_id=$1 AND id=$2`, [workspaceId, group.managed_certificate_id,
    certificatePem, receipt.fingerprintSha256, receipt.validTo, leaf.notBefore, leaf.issuer,
    leaf.subject, leaf.serialNumber, leaf.subjectAltNames, `vault:${intent.materialStoreRef}/${group.id}`]);
  const identity = (await client.query(`SELECT current_identity_id FROM certops_management_periods
    WHERE workspace_id=$1 AND id=$2 AND ended_at IS NULL`, [workspaceId, group.management_period_id])).rows[0]?.current_identity_id;
  if (!identity) fail("CERTOPS_PUBLICATION_IDENTITY_MISSING");
  await linkReconciledCertificateToken({ client, workspaceId, certificateId: group.managed_certificate_id, certificate: leaf });
  await require("./renewalProfileDerivation").ensureDerivedRenewalProfile({ client, workspaceId,
    certificateId: group.managed_certificate_id, payload: job.payload, certificate: leaf, operation: job.operation });
  await client.query(`UPDATE certops_material_versions SET state='published', publishing_claim_id=$4,
    provider_version=$5, fingerprint_sha256=$6, valid_to=$7, certificate_identity_id=$8, provider_version_ref=$9, published_at=clock_timestamp()
    WHERE workspace_id=$1 AND group_id=$2 AND id=$3`, [workspaceId, group.id, current.id,
    job.claim_id, typeof receipt.providerVersion === "number" ? receipt.providerVersion : null, receipt.fingerprintSha256, receipt.validTo, identity,
    typeof receipt.providerVersion === "string" ? receipt.providerVersion : null]);
  await client.query(`UPDATE certops_distribution_groups SET latest_material_version_id=$3
    WHERE workspace_id=$1 AND id=$2`, [workspaceId, group.id, current.id]);
  await enqueueDistributionEvent(client, workspaceId, "material_published", current.id,
    { groupId: group.id, materialVersionId: current.id,
      policyRevision: (await client.query(`SELECT revision FROM certops_distribution_policies WHERE workspace_id=$1 AND group_id=$2`,[workspaceId,group.id])).rows[0]?.revision || 0 });
  return { duplicate: false, materialVersionId: current.id };
}

async function buildRolloutIntent({ client, workspaceId, groupId, materialVersionId, maxParallel = 1, verificationOnly = false }) {
  const workspace = (await client.query(`SELECT certops_manual_rollout_revision,certops_distribution_authorization_revision
    FROM workspaces WHERE id=$1 FOR SHARE`, [workspaceId])).rows[0];
  if (!workspace) fail("CERTOPS_WORKSPACE_NOT_FOUND", 404);
  const group = await lockGroup(client, workspaceId, groupId);
  await assertDeployableVersion(client, workspaceId, groupId, materialVersionId, { verificationOnly: verificationOnly === true });
  const unresolved = await client.query(`SELECT 1 FROM certops_consumer_deployments d
    JOIN certificate_jobs j ON j.workspace_id=d.workspace_id AND (j.id=d.job_id OR j.id=d.staging_job_id)
    WHERE d.workspace_id=$1 AND d.group_id=$2 AND
      (j.needs_operator_reconciliation IS TRUE OR (j.status IN ('claimed','running')
        AND j.payload->'materialDeployment'->>'verificationOnly' IS DISTINCT FROM 'true'))
    LIMIT 1`, [workspaceId,groupId]);
  if (unresolved.rowCount) fail("CERTOPS_ROLLOUT_REQUIRES_RECONCILIATION");
  const version = (await client.query(`SELECT * FROM certops_material_versions
    WHERE workspace_id=$1 AND group_id=$2 AND id=$3 AND state='published'`, [workspaceId, groupId, materialVersionId])).rows[0];
  if (!version || new Date(version.valid_to).getTime() <= Date.now()) fail("CERTOPS_ROLLOUT_VERSION_INVALID");
  const bindings = (await client.query(`SELECT b.*,c.policy AS activation_policy FROM certops_consumer_bindings b
    LEFT JOIN certops_consumer_lifecycle c ON c.workspace_id=b.workspace_id AND c.binding_id=b.id
    WHERE b.workspace_id=$1 AND b.group_id=$2 AND b.state='active' ORDER BY b.id FOR SHARE OF b`, [workspaceId, groupId])).rows;
  if (bindings.some(b => b.connector === "windows-material-store-only-v1" && b.activation_policy?.independentStaging === true))
    fail("CERTOPS_DEPLOYMENT_STAGING_UNSUPPORTED", 422);
  if (!bindings.length || bindings.length > 1000 || !Number.isInteger(maxParallel) || maxParallel < 1 || maxParallel > 16) fail("CERTOPS_ROLLOUT_POLICY_INVALID", 422);
  const generation = Number(group.generation) + 1;
  if (typeof verificationOnly !== "boolean") fail("CERTOPS_ROLLOUT_POLICY_INVALID",422);
  const intent = { workspaceId, groupId, materialVersionId, generation, maxParallel, verificationOnly,
    workspaceAuthorizationRevision:String(workspace.certops_distribution_authorization_revision),
    manualRolloutAuthorizationRevision: String(workspace.certops_manual_rollout_revision),
    managementPeriodId: group.management_period_id, materialStoreRef: group.material_store_ref,
    issuanceProfileRevision: group.profile_revision, fingerprintSha256: version.fingerprint_sha256,
    providerVersion: versionOf(version), ...(group.material_store_provider && group.material_store_provider !== "vault-kv2" ? { provider: group.material_store_provider } : {}), bindings: bindings.map((b) => ({
    bindingId: b.id, agentId: b.assigned_agent_id, profileRef: b.deployment_profile_ref,
    profileRevision: b.profile_revision, authorizationRevision: b.authorization_revision,
    required: b.required, wave: b.wave, verificationPolicy: b.verification_policy, freshnessSeconds: b.freshness_seconds,
    ...(b.connector?{connector:b.connector}:{}), ...(b.activation_policy?{activationPolicy:b.activation_policy}:{}) })) };
  return { group, bindings, intent };
}

async function assertDeployableVersion(client, workspaceId, groupId, materialVersionId, { verificationOnly = false } = {}) {
  const version = await client.query(`SELECT v.id, i.fingerprint_sha256 FROM certops_material_versions v
    JOIN certops_certificate_identities i ON i.workspace_id=v.workspace_id AND i.id=v.certificate_identity_id
    WHERE v.workspace_id=$1 AND v.group_id=$2 AND v.id=$3 AND v.state='published'
      AND NOT EXISTS(SELECT 1 FROM certops_material_cleanups c WHERE c.workspace_id=v.workspace_id AND c.material_version_id=v.id AND c.state IN ('fenced','soft_deleted'))
      AND v.valid_to>clock_timestamp() AND i.lifecycle_status='active' FOR SHARE OF i`,
  [workspaceId,groupId,materialVersionId]);
  if (!version.rowCount) fail("CERTOPS_ROLLOUT_VERSION_INVALID");
  if (verificationOnly) return;
  // Use the selected version's immutable fingerprint, not the management
  // source's current certificate: a replacement may already be published.
  if (await isObservedCertificateCompromised(client, workspaceId, version.rows[0].fingerprint_sha256)) fail("CERTOPS_ROLLOUT_VERSION_INVALID");
}

async function createRolloutSnapshot({ client, workspaceId, groupId, materialVersionId, approvalJobId, approvedIntentHash, maxParallel = 1, verificationOnly = false, approvalRequired = true }) {
  const existing = (await client.query(`SELECT id FROM certops_distribution_rollouts WHERE workspace_id=$1 AND approval_job_id=$2`, [workspaceId, approvalJobId])).rows[0];
  if (existing) return { rolloutId: existing.id, duplicate: true };
  const { bindings, intent } = await buildRolloutIntent({ client, workspaceId, groupId, materialVersionId, maxParallel, verificationOnly });
  const generation = intent.generation;
  if (hashIntent(intent) !== approvedIntentHash) fail("CERTOPS_ROLLOUT_APPROVAL_MISMATCH");
  const approval = (await client.query(`SELECT approved_canonical_intent_hash, approved_payload_hash, status, payload
    FROM certificate_jobs WHERE workspace_id=$1 AND id=$2 FOR SHARE`, [workspaceId, approvalJobId])).rows[0];
  const { computeJobPayloadApprovalHash } = require("./jobApprovals");
  if (!approval || approval.status !== "pending" ||
    hashIntent(approval.payload.distributionRollout) !== approvedIntentHash) fail("CERTOPS_ROLLOUT_APPROVAL_REQUIRED");
  await require("./manualRolloutAuthority").assertManualRolloutAuthority(client, workspaceId, groupId, approvalJobId);
  if (approvalRequired) {
    if (!approval.approved_payload_hash ||
      computeJobPayloadApprovalHash(approval.payload) !== approval.approved_payload_hash) fail("CERTOPS_ROLLOUT_APPROVAL_REQUIRED");
  } else {
    // The opt-out is internal and applies only to a new, ungated request while
    // the authoritative workspace policy is off. Keep the workspace locked
    // through the snapshot; a concurrent policy change cannot bypass it.
    const workspace = (await client.query("SELECT certops_require_approval_always FROM workspaces WHERE id=$1 FOR SHARE",[workspaceId])).rows[0];
    if (!workspace || workspace.certops_require_approval_always !== false || approval.approved_payload_hash) fail("CERTOPS_ROLLOUT_APPROVAL_REQUIRED");
  }
  const rolloutId = crypto.randomUUID();
  await client.query(`INSERT INTO certops_distribution_rollouts(id,workspace_id,group_id,material_version_id,
    generation,approved_intent_hash,approval_job_id,max_parallel,verification_only) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
  [rolloutId, workspaceId, groupId, materialVersionId, generation, approvedIntentHash, approvalJobId, maxParallel, verificationOnly]);
  for (const b of bindings) {
    await client.query(`INSERT INTO certops_consumer_deployments(workspace_id,group_id,rollout_id,binding_id,
      assigned_agent_id,deployment_profile_ref,profile_revision,authorization_revision,required,wave,verification_policy,freshness_seconds,activation_policy,connector)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, [workspaceId, groupId, rolloutId, b.id,
      b.assigned_agent_id, b.deployment_profile_ref, b.profile_revision, b.authorization_revision, b.required, b.wave, b.verification_policy, b.freshness_seconds,b.activation_policy || null,b.connector || null]);
    await client.query(`INSERT INTO certops_consumer_current_state(workspace_id,group_id,binding_id,desired_material_version_id,desired_generation)
      VALUES($1,$2,$3,$4,$5) ON CONFLICT(workspace_id,binding_id) DO UPDATE
      SET desired_material_version_id=EXCLUDED.desired_material_version_id, desired_generation=EXCLUDED.desired_generation`,
    [workspaceId, groupId, b.id, materialVersionId, generation]);
  }
  await client.query(`UPDATE certops_distribution_groups SET generation=$3 WHERE workspace_id=$1 AND id=$2`, [workspaceId, groupId, generation]);
  await enqueueDistributionEvent(client, workspaceId, "distribution_rollout_requested", rolloutId, { groupId, rolloutId });
  return { rolloutId, ...intent };
}

async function acceptDeploymentReceipt({ client, workspaceId, agentId, job, receipt, jobStatus, errorMessage }) {
  validateDistributionContract("deploymentReceipt", receipt);
  const intent = validateDistributionContract("materialDeployment", job.payload.materialDeployment);
  await lockGroup(client, workspaceId, intent.groupId);
  const row = (await client.query(`SELECT d.*, r.generation, r.material_version_id, r.state AS rollout_state,
    b.state AS binding_state,b.authorization_revision AS current_authorization_revision,
    s.desired_generation,s.desired_material_version_id,v.fingerprint_sha256,v.valid_to,
    v.certificate_identity_id,a.platform AS agent_platform
    FROM certops_consumer_deployments d JOIN certops_distribution_rollouts r
      ON r.workspace_id=d.workspace_id AND r.id=d.rollout_id
    JOIN certops_consumer_bindings b ON b.workspace_id=d.workspace_id AND b.id=d.binding_id
    JOIN certops_consumer_current_state s ON s.workspace_id=d.workspace_id AND s.binding_id=d.binding_id
    JOIN certops_material_versions v ON v.workspace_id=r.workspace_id AND v.id=r.material_version_id
    JOIN certops_agents a ON a.workspace_id=d.workspace_id AND a.id=d.assigned_agent_id
    WHERE d.workspace_id=$1 AND d.rollout_id=$2 AND d.binding_id=$3 FOR UPDATE OF d,s`,
  [workspaceId, intent.rolloutId, intent.bindingId])).rows[0];
  const preparationOnly = intent.preparationOnly === true;
  if (!row || (preparationOnly ? row.staging_job_id : row.job_id) !== job.id || row.assigned_agent_id !== agentId ||
    job.claimed_by_agent_id !== agentId || receipt.workspaceId !== workspaceId || receipt.groupId !== row.group_id ||
    receipt.bindingId !== row.binding_id || receipt.materialVersionId !== row.material_version_id ||
    intent.verificationPolicy !== row.verification_policy || (intent.connector || null) !== (row.connector || null) ||
    intent.authorizationRevision !== row.authorization_revision ||
    intent.deploymentProfileRef !== row.deployment_profile_ref || intent.profileRevision !== row.profile_revision ||
    receipt.generation !== Number(row.generation) || receipt.fingerprintSha256 !== row.fingerprint_sha256 ||
    receipt.validTo !== new Date(row.valid_to).toISOString()) fail("CERTOPS_DEPLOYMENT_RECEIPT_MISMATCH");
  if (receipt.trustValidated && !receipt.servedVerified || receipt.servedVerified && !receipt.bound || receipt.bound && !receipt.installed || receipt.installed && !receipt.fetched) fail("CERTOPS_DEPLOYMENT_STAGES_INVALID", 422);
  if (row.connector === "windows-material-store-only-v1" &&
    (row.agent_platform !== "win32" || row.verification_policy !== "installed" || preparationOnly))
    fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH", 422);
  const filesOnly = row.verification_policy === "installed";
  if (filesOnly && row.agent_platform === "win32" && row.connector !== "windows-material-store-only-v1") fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH", 422);
  if (filesOnly && (receipt.bound || receipt.servedVerified || receipt.trustValidated)) fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH", 422);
  if (preparationOnly && (row.activation_policy?.independentStaging !== true || receipt.installed || receipt.bound || receipt.servedVerified || receipt.trustValidated))
    fail("CERTOPS_DEPLOYMENT_STAGES_INVALID", 422);
  const assurance = preparationOnly ? receipt.staged === true && receipt.fetched : filesOnly ? receipt.installed
    : receipt.servedVerified && (row.verification_policy !== "trust" || receipt.trustValidated);
  if (jobStatus === "succeeded" && !assurance) fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISSING", 422);
  const lease = await client.query(`SELECT 1 FROM certificate_jobs WHERE workspace_id=$1 AND id=$2 AND claim_id=$3 AND lease_expires_at>clock_timestamp()`, [workspaceId, job.id, job.claim_id]);
  if (!lease.rowCount) fail("CERTOPS_DEPLOYMENT_CLAIM_EXPIRED");
  const age = Date.now() - Date.parse(receipt.observedAt);
  if (!Number.isFinite(age) || age < -30000 || age > row.freshness_seconds * 1000) fail("CERTOPS_DEPLOYMENT_EVIDENCE_STALE");
  if (preparationOnly) {
    const stage = jobStatus === "succeeded" ? "staged" : jobStatus === "orphaned_unknown_effect" ? jobStatus : "failed";
    await client.query(`UPDATE certops_consumer_deployments SET stage=$4,staging_receipt=$5,failure_code=$6
      WHERE workspace_id=$1 AND rollout_id=$2 AND binding_id=$3`,
      [workspaceId,intent.rolloutId,intent.bindingId,stage,jobStatus === "succeeded" ? receipt : null,
        jobStatus === "succeeded" ? null : publicFailureCode(errorMessage,jobStatus)]);
    await enqueueDistributionEvent(client,workspaceId,"distribution_rollout_requested",`${intent.rolloutId}:${job.id}:${job.claim_id}`,
      {groupId:intent.groupId,rolloutId:intent.rolloutId});
    return {historicalOnly:true,stage};
  }
  const stage = jobStatus === "orphaned_unknown_effect" ? "orphaned_unknown_effect" : jobStatus === "failed" ? "failed" : receipt.trustValidated ? "trust_validated" : receipt.servedVerified ? "served_verified" : receipt.bound ? "bound" : receipt.installed ? "installed" : "fetched";
  await client.query(`UPDATE certops_consumer_deployments SET stage=$4,observed_fingerprint_sha256=$5,
    observed_valid_to=$6,observed_at=$7,failure_code=$8 WHERE workspace_id=$1 AND rollout_id=$2 AND binding_id=$3`,
  [workspaceId, intent.rolloutId, intent.bindingId, stage, receipt.fingerprintSha256, receipt.validTo, receipt.observedAt,
    ["failed","orphaned_unknown_effect"].includes(jobStatus)?publicFailureCode(errorMessage,jobStatus):null]);
  // Match retirement's advisory fence without waiting in the reverse lock
  // order. Keep late evidence, but never promote a retired/busy identity.
  const retirement = await client.query(`SELECT pg_try_advisory_xact_lock_shared(
    hashtextextended('certops-identity-retirement:' || $1::text,0)) AS locked`, [row.certificate_identity_id]);
  const identity = retirement.rows[0]?.locked === true
    ? await client.query(`SELECT lifecycle_status FROM certops_certificate_identities WHERE workspace_id=$1 AND id=$2`,
      [workspaceId,row.certificate_identity_id]) : null;
  const identityActive = identity?.rows[0]?.lifecycle_status === "active";
  const current = identityActive && row.binding_state === "active" && row.current_authorization_revision === row.authorization_revision &&
    Number(row.desired_generation) === receipt.generation && row.desired_material_version_id === receipt.materialVersionId &&
    ["pending","deploying"].includes(row.rollout_state) && jobStatus === "succeeded" && assurance;
  if (current) await client.query(`UPDATE certops_consumer_current_state SET accepted_generation=$3,
    observed_material_version_id=$4,observed_fingerprint_sha256=$5,observed_valid_to=$6,verification_method=$7,observed_at=$8
    WHERE workspace_id=$1 AND binding_id=$2 AND accepted_generation<=$3`, [workspaceId, intent.bindingId,
    receipt.generation, receipt.materialVersionId, receipt.fingerprintSha256, receipt.validTo,
    filesOnly ? "installed" : receipt.trustValidated ? "trust" : "served", receipt.observedAt]);
  await enqueueDistributionEvent(client, workspaceId, "distribution_rollout_requested", `${intent.rolloutId}:${job.id}:${job.claim_id}`, { groupId: intent.groupId, rolloutId: intent.rolloutId });
  return { historicalOnly: !current, retirementConflict: !identityActive, stage };
}

async function consumerMatrix({ client, workspaceId, groupId, groupIds }) {
  const ids = groupIds ? groupIds.map(normalizeDistributionId) : [normalizeDistributionId(groupId)];
  return (await client.query(`SELECT b.id AS binding_id,b.group_id,b.assigned_agent_id,b.required,b.verification_policy,b.connector,
    b.state AS binding_state,b.deployment_profile_ref,b.freshness_seconds,
    b.profile_revision,b.authorization_revision,b.wave,c.policy AS activation_policy,
    a.status AS agent_status,a.last_seen_at AS agent_last_seen_at,desired.fingerprint_sha256 AS desired_fingerprint_sha256,
    COALESCE(NULLIF(a.name,''),NULLIF(a.hostname,''),'Unnamed agent') AS agent_name,a.platform AS agent_platform,
    COALESCE(to_jsonb(desired.provider_version_ref),to_jsonb(desired.provider_version)) AS desired_version,
    COALESCE(to_jsonb(observed.provider_version_ref),to_jsonb(observed.provider_version)) AS observed_version,
    (s.observed_at IS NOT NULL AND s.observed_at<=clock_timestamp()-b.freshness_seconds*interval '1 second') AS stale,
    s.desired_material_version_id,s.desired_generation,s.accepted_generation,s.observed_material_version_id,
    s.observed_fingerprint_sha256,s.observed_valid_to,s.verification_method,s.observed_at,
    ((s.accepted_generation=s.desired_generation OR EXISTS (
        SELECT 1 FROM certops_distribution_rollouts verifying
        JOIN certops_consumer_deployments current_deployment ON current_deployment.workspace_id=verifying.workspace_id AND current_deployment.rollout_id=verifying.id
        LEFT JOIN certificate_jobs verification_job ON verification_job.workspace_id=current_deployment.workspace_id AND verification_job.id=current_deployment.job_id
        WHERE verifying.workspace_id=b.workspace_id AND verifying.group_id=b.group_id
          AND verifying.generation=s.desired_generation AND verifying.material_version_id=s.desired_material_version_id
          AND verifying.verification_only AND verifying.state IN ('pending','deploying')
          AND current_deployment.binding_id=b.id AND current_deployment.authorization_revision=b.authorization_revision
          AND current_deployment.stage='pending'
          AND (current_deployment.job_id IS NULL OR verification_job.status IN ('pending_approval','pending','claimed','running'))
          AND NOT EXISTS (SELECT 1 FROM certops_consumer_deployments failed_deployment
            JOIN certops_distribution_rollouts failed_rollout ON failed_rollout.workspace_id=failed_deployment.workspace_id AND failed_rollout.id=failed_deployment.rollout_id
            JOIN certificate_job_log failure ON failure.workspace_id=failed_deployment.workspace_id AND failure.job_id=failed_deployment.job_id
            WHERE failed_deployment.workspace_id=b.workspace_id AND failed_deployment.binding_id=b.id
              AND failed_rollout.verification_only AND failed_rollout.generation>s.accepted_generation AND failure.event_type='job.failed')
      )) AND s.observed_material_version_id=s.desired_material_version_id
      AND s.observed_valid_to>clock_timestamp() AND b.state='active'
      AND (b.verification_policy<>'installed' OR a.platform IS DISTINCT FROM 'win32' OR b.connector='windows-material-store-only-v1')
      AND EXISTS (SELECT 1 FROM certops_consumer_deployments proof
        JOIN certops_distribution_rollouts rollout ON rollout.workspace_id=proof.workspace_id AND rollout.id=proof.rollout_id
        JOIN certops_material_versions material ON material.workspace_id=rollout.workspace_id AND material.id=rollout.material_version_id
        JOIN certops_certificate_identities identity ON identity.workspace_id=material.workspace_id AND identity.id=material.certificate_identity_id
        JOIN certops_distribution_groups current_group ON current_group.workspace_id=proof.workspace_id AND current_group.id=proof.group_id
        JOIN certops_management_periods period ON period.workspace_id=current_group.workspace_id AND period.id=current_group.management_period_id
          AND period.managed_certificate_id=current_group.managed_certificate_id
        WHERE proof.workspace_id=b.workspace_id AND proof.binding_id=b.id AND rollout.generation=s.accepted_generation
          AND proof.authorization_revision=b.authorization_revision AND identity.lifecycle_status='active'
          AND current_group.state='active' AND period.ended_at IS NULL
          AND material.id=s.observed_material_version_id AND material.management_period_id=period.id
          AND proof.verification_policy=b.verification_policy
          AND ((b.verification_policy='installed' AND proof.stage='installed' AND s.verification_method='installed')
            OR (b.verification_policy='served' AND proof.stage IN ('served_verified','trust_validated') AND s.verification_method IN ('served','trust'))
            OR (b.verification_policy='trust' AND proof.stage='trust_validated' AND s.verification_method='trust')))
      AND s.observed_at>clock_timestamp()-b.freshness_seconds*interval '1 second') AS converged,
    (SELECT jsonb_build_object('stage',d.stage,'failureCode',COALESCE(d.failure_code,j.error_code),'jobId',COALESCE(d.job_id,d.staging_job_id),'jobStatus',j.status,'attemptCount',j.attempt_count,'needsOperatorReconciliation',j.needs_operator_reconciliation,
      'stagingJobId',d.staging_job_id,'stagingReceipt',d.staging_receipt,
      'observedFingerprint',d.observed_fingerprint_sha256,'observedValidTo',d.observed_valid_to,'observedAt',d.observed_at,
      'rolloutId',r.id,'rolloutState',r.state,'rolloutRequestJobId',r.approval_job_id)
      || CASE WHEN j.needs_operator_reconciliation IS FALSE AND j.result_metadata->>'reconciliationJobId' IS NOT NULL
          AND j.result_metadata->>'reconciliationProofKind'='absent'
        THEN jsonb_build_object('reconciliationProofKind','absent') ELSE '{}'::jsonb END
      FROM certops_consumer_deployments d JOIN certops_distribution_rollouts r ON r.workspace_id=d.workspace_id AND r.id=d.rollout_id
      LEFT JOIN certificate_jobs j ON j.workspace_id=d.workspace_id AND j.id=COALESCE(d.job_id,d.staging_job_id)
      WHERE d.workspace_id=b.workspace_id AND d.binding_id=b.id ORDER BY r.generation DESC LIMIT 1) AS latest_deployment
    FROM certops_consumer_bindings b LEFT JOIN certops_consumer_current_state s
    ON s.workspace_id=b.workspace_id AND s.binding_id=b.id
    LEFT JOIN certops_agents a ON a.workspace_id=b.workspace_id AND a.id=b.assigned_agent_id
    LEFT JOIN certops_consumer_lifecycle c ON c.workspace_id=b.workspace_id AND c.binding_id=b.id
    LEFT JOIN certops_material_versions desired ON desired.workspace_id=s.workspace_id AND desired.id=s.desired_material_version_id
    LEFT JOIN certops_material_versions observed ON observed.workspace_id=s.workspace_id AND observed.id=s.observed_material_version_id
    WHERE b.workspace_id=$1 AND b.group_id=ANY($2::uuid[]) ORDER BY b.id`,
  [workspaceId, ids])).rows.map(row => ({ ...row,
    files_installed: row.converged === true && row.verification_policy === "installed" && row.connector == null,
    store_installed: row.converged === true && row.verification_policy === "installed" && row.connector === "windows-material-store-only-v1",
    live_verified: row.converged === true && ["served", "trust"].includes(row.verification_policy),
  }));
}

module.exports = { validateDistributionContract, normalizeDistributionId, hashIntent, enqueueDistributionEvent, buildRolloutIntent, lockGroup, resolveDistributionJobDefaults, createGroupForSource, allocateMaterialVersion, hasUnresolvedPublication,
  acceptPublicationReceipt, createRolloutSnapshot, acceptDeploymentReceipt, consumerMatrix, assertDeployableVersion, publicFailureCode };
