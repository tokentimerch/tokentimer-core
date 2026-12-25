"use strict";

// A workspace in which every stored server, agent, path and location value holds
// a "zz-" word, so that a whole response can be searched for all of them at once.
const assert = require("node:assert/strict");
const { randomBytes, randomUUID } = require("node:crypto");

assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /_test$/);
const { pool } = require("../../../apps/api/db/database");

const hex = (bytes) => randomBytes(bytes).toString("hex");
const query = async (sql, params) => (await pool.query(sql, params)).rows;

const LOCATION = Object.freeze({
  agent: "zz-agent-id",
  agentName: "zz-agent-name",
  agentHost: "zz-agent-host",
  certPath: "/zz-cert-path/app.pem",
  keyPath: "/zz-key-path/app.key",
  keyReference: "zz-key-reference",
  host: "zz-target-host",
  targetName: "zz-target-name",
  targetUrl: "https://zz-target-url:8443",
  reference: "file:///zz-deployment/app.pem",
  reload: "zz-reload.service",
  cluster: "zz-cluster",
  errorText: "cannot open /zz-error-text/app.key",
  detail: "zz-revocation-detail",
  site: "zz-iis-site",
});

const JOB_PAYLOAD = Object.freeze({
  action: "renew",
  keyMode: "agent-local",
  sans: ["app.example.com"],
  keyAlgorithm: "ecdsa",
  target: { type: "windows-iis", reference: LOCATION.host, store: "zz-store",
    binding: { site: LOCATION.site, port: 443, address: "zz-address", sniHost: "zz-sni" } },
  agentId: LOCATION.agent,
  keyReference: LOCATION.keyReference,
  commandRef: "zz-command",
  caEndpoint: "https://zz-ca/directory",
  certPath: LOCATION.certPath,
  keyPath: LOCATION.keyPath,
  reloadService: LOCATION.reload,
  verifyHost: LOCATION.host,
  dnsZone: "zz-dns-zone",
  dnsProvider: "zz-dns-provider",
  deploymentTargets: [
    { type: "nginx", reference: LOCATION.host, certPath: LOCATION.certPath, keyPath: LOCATION.keyPath, reloadService: LOCATION.reload },
    { type: "domain", reference: LOCATION.host },
  ],
  materialDeployment: { groupId: randomUUID(), materialStoreRef: "zz-store-alias" },
  desiredCertificate: { certificateName: "zz-k8s-name", namespace: "zz-namespace", secretName: "zz-secret" },
  futureField: "zz-future-field",
});

// A complete profile, so that the certificate depends on a real renewal agent.
function renewalProfile(reference) {
  const target = { type: "endpoint", reference, certPath: LOCATION.certPath };
  return {
    schemaVersion: 1, profileId: randomUUID(), profileName: "Edge profile",
    sanPolicy: { mode: "exact", sans: ["app.example.com"], allowWildcards: false },
    keyAlgorithm: "rsa", keySize: 2048, keyRotationPolicy: { rotateOnRenew: true }, preferredChain: null,
    ca: { endpoint: "https://zz-ca/directory", accountRef: null, eabRef: null },
    acme: { kind: "certbot", commandRef: "zz-command" },
    dns: { provider: "cloudflare", zone: "zz-dns-zone" },
    deploymentTargets: [target], target, verification: { host: null, port: null, requireMatch: false },
  };
}

async function createUser(label) {
  const [user] = await query(
    `INSERT INTO users(email, display_name, email_verified, password_hash)
     VALUES($1, $2, TRUE, 'synthetic-fixture') RETURNING id`,
    [`${label}-${randomUUID()}@example.test`, label],
  );
  return user.id;
}

async function createViewerWorkspace() {
  const [owner, manager, viewer] = [await createUser("Owner"), await createUser("Manager"), await createUser("Viewer")];
  const workspaceId = randomUUID();
  await query("INSERT INTO workspaces(id, name, created_by) VALUES($1, 'Viewer visibility', $2)", [workspaceId, owner]);
  for (const [user, role] of [[owner, "admin"], [manager, "workspace_manager"], [viewer, "viewer"]]) {
    await query(
      `INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES($1, $2, $3)
       ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = EXCLUDED.role`,
      [workspaceId, user, role],
    );
  }
  const [agent] = await query(
    `INSERT INTO certops_agents(workspace_id, agent_id, name, hostname, platform, agent_version, protocol_version,
       credential_prefix, credential_hash, last_seen_at, supported_operations, supported_dns_providers,
       declared_target_selectors, declared_command_profile_names)
     VALUES($1, $2, $3, $4, 'linux', '1.0.0', '1.0.0', $5, $6, NOW(), '["renew","deploy"]', '["cloudflare"]',
       $7::jsonb, '["zz-command"]') RETURNING id`,
    [workspaceId, LOCATION.agent, LOCATION.agentName, LOCATION.agentHost, `ttagent_${hex(8)}`, hex(32),
      JSON.stringify([LOCATION.host])],
  );

  const fingerprint = hex(32);
  const [token] = await query(
    `INSERT INTO tokens(user_id, workspace_id, created_by, name, expiration, type, category, domains, location)
     VALUES($1, $2, $1, 'app.example.com', CURRENT_DATE + 30, 'ssl_cert', 'cert', '{app.example.com}', 'app.example.com') RETURNING id`,
    [owner, workspaceId],
  );
  const createProfile = async (name, reference) => (await query(
    "INSERT INTO certificate_profiles(workspace_id, name, status, public_metadata) VALUES($1, $2, 'active', $3::jsonb) RETURNING id",
    [workspaceId, name, JSON.stringify({ renewalProfile: renewalProfile(reference) })],
  ))[0];
  const profile = await createProfile("Edge profile", LOCATION.host);
  const sourceRef = `${LOCATION.agent}${LOCATION.certPath}`;
  const [certificate] = await query(
    `INSERT INTO managed_certificates(workspace_id, token_id, profile_id, status, source, source_ref, name, common_name,
       subject_alt_names, issuer, serial_number, fingerprint_sha256, not_before, not_after, key_mode, key_reference,
       deployed_cert_path, deployed_agent_id, created_by)
     VALUES($1, $2, $3, 'active', 'agent_filesystem', $4, 'app.example.com', 'app.example.com', '{app.example.com}',
       'Example CA', '0a1b', $5, NOW() - INTERVAL '10 days', NOW() + INTERVAL '30 days', 'agent-local', $6, $7, $8, $9) RETURNING id`,
    [workspaceId, token.id, profile.id, sourceRef, fingerprint, LOCATION.keyReference, LOCATION.certPath, agent.id, owner],
  );
  // No agent supports this target, so the renewal summary quotes its name.
  const uncovered = await createProfile("Uncovered profile", "zz-uncovered-host");
  const [uncoveredCertificate] = await query(
    `INSERT INTO managed_certificates(workspace_id, profile_id, status, source, common_name, key_mode, not_after)
     VALUES($1, $2, 'active', 'manual', 'uncovered.example.com', 'agent-local', NOW() + INTERVAL '30 days') RETURNING id`,
    [workspaceId, uncovered.id],
  );
  const [target] = await query(
    `INSERT INTO certificate_targets(workspace_id, name, target_type, source, source_ref, hostname, url, deployment_reference, location_kind)
     VALUES($1, $2, 'agent-host', 'agent_filesystem', $3, $4, $5, $6, 'filesystem') RETURNING id`,
    [workspaceId, LOCATION.targetName, sourceRef, LOCATION.host, LOCATION.targetUrl, LOCATION.reference],
  );
  const now = new Date();
  const observedRevocation = {
    verdict: "good", chainStatus: "valid", checkedAt: now.toISOString(),
    validUntil: new Date(now.getTime() + 86400000).toISOString(), detail: LOCATION.detail,
  };
  await query(
    `INSERT INTO certificate_instances(workspace_id, managed_certificate_id, target_id, token_id, status, source, source_ref,
       observed_fingerprint_sha256, deployment_reference, observed_at, public_metadata, location_kind, presence_state, evidence_kind, captured_at)
     VALUES($1, $2, $3, $4, 'active', 'agent_filesystem', $5, $6, $7, NOW(), $8::jsonb, 'filesystem', 'confirmed_present', 'stored_copy', NOW())`,
    [workspaceId, certificate.id, target.id, token.id, sourceRef, fingerprint, LOCATION.reference, JSON.stringify({ observedRevocation })],
  );

  const addJob = async ({ operation = "renew", status, errorCode = null, errorMessage = null, controller = null, claimed = true, approval = false }) => {
    const [job] = await query(
      `INSERT INTO certificate_jobs(workspace_id, operation, status, source, subject_type, subject_id, payload, result_metadata,
         error_code, error_message, assigned_agent_id, claimed_by_agent_id, claimed_by_controller_cluster_id, claim_id, attempt_count,
         requested_by_user_id, required_target_selector, required_command_profile, certificate_token_id)
       VALUES($1, $2, $3, 'api', 'managed_certificate', $4, $5::jsonb, $6::jsonb, $7, $8, $9, $10, $11, $12, 1, $13, $14, 'zz-profile', $15) RETURNING id`,
      [workspaceId, operation, status, certificate.id, JSON.stringify(JOB_PAYLOAD),
        JSON.stringify({ outcome: "installed", keyRotated: true, preflightVerdict: { caCheck: "safe", caConfig: "zz-ca-config" } }),
        errorCode, errorMessage, agent.id, claimed ? agent.id : null, controller, claimed ? randomUUID() : null, owner,
        LOCATION.host, token.id],
    );
    return job.id;
  };
  const failed = await addJob({ status: "failed", errorCode: "AGENT_RESULT_FAILED", errorMessage: LOCATION.errorText, controller: LOCATION.cluster });
  const waiting = await addJob({ status: "pending", errorCode: "CERTOPS_IIS_STORE_OWNERSHIP_CHANGED", errorMessage: LOCATION.errorText, claimed: false });

  const addLog = (jobId, { eventType, status, message, metadata, userId = null, tokenId = null }) => query(
    `INSERT INTO certificate_job_log(workspace_id, job_id, event_type, status, message, metadata, created_by_user_id, created_by_api_token_id)
     VALUES($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`,
    [workspaceId, jobId, eventType, status, message, JSON.stringify(metadata), userId, tokenId],
  );
  const [apiToken] = await query(
    `INSERT INTO api_tokens(workspace_id, name, token_prefix, token_hash, scopes, created_by)
     VALUES($1, 'Executor', $2, $3, '{certops:events:write}', $4) RETURNING id`,
    [workspaceId, `ttx_${hex(8)}`, hex(32), owner],
  );
  await addLog(failed, { eventType: "approval.granted", status: "pending", message: "Approved for tonight", metadata: { payloadHash: hex(32) }, userId: manager });
  await addLog(failed, { eventType: "job.progress", status: "running", message: "reloading zz-executor-text",
    metadata: { host: LOCATION.host, attempt: 2, note: "zz-note", step: "/zz-step/app.key" }, tokenId: apiToken.id });
  await addLog(failed, { eventType: "job.failed", status: "failed", message: LOCATION.errorText,
    metadata: { agentId: LOCATION.agent, errorCode: "AGENT_RESULT_FAILED", outcome: "installed", preflightVerdict: { caConfig: "zz-ca-config" } } });
  await query(
    `INSERT INTO certificate_evidence(workspace_id, job_id, evidence_type, subject_type, subject_id, metadata, observed_at, created_by_agent_id)
     VALUES($1, $2, 'validation.failed', 'managed_certificate', $3, $4::jsonb, NOW(), $5)`,
    [workspaceId, failed, certificate.id, JSON.stringify({
      agentId: LOCATION.agent, targetHost: LOCATION.host, filePath: LOCATION.certPath, stderrExcerpt: "zz-stderr",
      summary: "Deployed to zz-summary", step: "verify", exitCode: 1, fingerprintSha256: fingerprint,
      certificateName: "zz-k8s-name", namespace: "zz-namespace", locationSlot: "zz-slot",
      observedRevocationDetail: LOCATION.detail, observedRevocationVerdict: "good",
    }), agent.id],
  );
  const audit = (action, metadata) => query(
    `INSERT INTO audit_events(workspace_id, actor_user_id, action, target_type, metadata) VALUES($1, $2, $3, 'certops', $4::jsonb)`,
    [workspaceId, owner, action, JSON.stringify(metadata)],
  );
  const names = { agentId: LOCATION.agent, hostname: LOCATION.agentHost, host: LOCATION.host };
  const binding = { windowsStore: "zz-store", windowsBindingSite: LOCATION.site, windowsBindingSniHost: "zz-sni" };
  await audit("CERTOPS_AGENT_REGISTERED", { ...names, declaredTargetSelectors: [LOCATION.host], declaredCommandProfileNames: ["zz-command"], agentVersion: "1.0.0" });
  await audit("CERTOPS_AGENT_RETIRED", { agentId: LOCATION.agent, reason: "Server replaced", force: false });
  await audit("CERTOPS_JOB_FAILED", { agentId: LOCATION.agent, errorMessage: LOCATION.errorText, errorCode: "AGENT_RESULT_FAILED", jobId: failed, ...binding });
  await audit("CERTOPS_JOB_CREATED_AUTOMATIC", { jobId: failed, commonName: "app.example.com", ...binding });
  await audit("CERTOPS_CERTIFICATE_ISSUED", { agentId: LOCATION.agent, deployedCertPath: LOCATION.certPath, commonName: "app.example.com" });
  await audit("CERTOPS_TRUST_ANCHOR_DISTRIBUTED", { ...names, store: "zz-store", outcome: "installed" });
  await audit("CERTOPS_WINDOWS_IIS_UPDATE_ENABLED", { site: LOCATION.site, boundAddress: "zz-address", sniHost: "zz-sni", port: 443, fingerprintSha256: fingerprint });
  await audit("CERTOPS_CONTROLLER_PROVISION_INTENT_CREATED", { clusterId: LOCATION.cluster, namespace: "zz-namespace", secretName: "zz-secret", certificateName: "zz-k8s-name", dnsNames: ["app.example.com"] });
  await audit("CERTOPS_EXECUTOR_EVENT_ACCEPTED", { namespace: "zz-namespace", certificateName: "zz-k8s-name", jobId: failed });
  const [identity] = await query(
    "SELECT id FROM certops_certificate_identities WHERE workspace_id = $1 AND fingerprint_sha256 = $2",
    [workspaceId, fingerprint],
  );

  return {
    workspaceId, owner, manager, viewer, fingerprint,
    agentRowId: agent.id, certificateId: certificate.id, uncoveredCertificateId: uncoveredCertificate.id,
    identityId: identity.id, targetId: target.id, tokenId: token.id, failedJobId: failed, waitingJobId: waiting,
  };
}

module.exports = { createViewerWorkspace, pool };
