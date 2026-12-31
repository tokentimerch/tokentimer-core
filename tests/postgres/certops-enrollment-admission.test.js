"use strict";

// Own PostgreSQL, real admission services and separate pool connections.
const { before, after, test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, randomBytes } = require("node:crypto");
const { spawnSync } = require("node:child_process");
let pool, enrollments, scheduler, profiles, container;
const name = "tt-core-enrollment-admission-" + randomUUID();
const CA = "ca01.corp.example.com\\Corp Issuing CA 01", TEMPLATE = "TokenTimerWebServer", KEY = "ab".repeat(32);
const TARGET = { type: "windows-iis", reference: "app.example.com", store: "WebHosting", binding: { site: "Shop", port: 443 } };
function docker(args) {
  const result = spawnSync("docker", args, { encoding: "utf8", timeout: 120000 });
  assert.equal(result.status, 0, result.stderr || String(result.error));
  return result.stdout.trim();
}
before(async () => {
  container = docker(["run", "-d", "--name", name, "--label", "tokentimer.test=core-enrollment-admission",
    "--memory=512m", "--cpus=2", "-p", "127.0.0.1::5432", "-e", "POSTGRES_USER=admission_test",
    "-e", "POSTGRES_PASSWORD=isolated-admission-only", "-e", "POSTGRES_DB=certops_admission_ci_test", "postgres:16-alpine"]);
  const port = JSON.parse(docker(["inspect", container]))[0].NetworkSettings.Ports["5432/tcp"][0].HostPort;
  let ready = false;
  for (let i = 0; i < 600; i++) {
    if (spawnSync("docker", ["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "admission_test"], { timeout: 10000 }).status === 0) { ready = true; break; }
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  assert.ok(ready);
  Object.assign(process.env, { NODE_ENV: "test", CERTOPS_ENABLED: "true", DB_HOST: "127.0.0.1", DB_PORT: port,
    DB_NAME: "certops_admission_ci_test", DB_USER: "admission_test", DB_PASSWORD: "isolated-admission-only" });
  // The migrator owns a separate pool. Run it in a child process so it closes
  // before the test removes its temporary PostgreSQL container.
  const migration = spawnSync(process.execPath, ["apps/api/migrations/migrate.js"], { encoding: "utf8", timeout: 120000, env: process.env });
  assert.equal(migration.status, 0, migration.stderr || String(migration.error));
  ({ pool } = require("../../apps/api/db/database"));
  enrollments = require("../../apps/api/services/certops/certificateEnrollments");
  scheduler = require("../../apps/api/services/certops/renewalScheduler");
  profiles = require("../../apps/api/services/certops/renewalProfileAdmin");
}, { timeout: 300000 });
after(async () => {
  if (pool) await pool.end();
  if (container) {
    const info = JSON.parse(docker(["inspect", container]))[0];
    assert.equal(info.Name, "/" + name);
    assert.equal(info.Config.Labels["tokentimer.test"], "core-enrollment-admission");
    docker(["rm", "--force", "--volumes", container]);
  }
});
async function fixture() {
  const email = randomUUID() + "@example.test", workspaceId = randomUUID();
  const actor = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'Admission','x','local',true) RETURNING id", [email])).rows[0].id;
  await pool.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'Admission',$2,'oss')", [workspaceId, actor]);
  await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES($1,$2,'workspace_manager') ON CONFLICT DO NOTHING", [workspaceId, actor]);
  const issuerId = (await pool.query("INSERT INTO certificate_issuers(workspace_id,kind,name,current_version,revalidation_required) VALUES($1,'adcs','Admission CA',1,false) RETURNING id", [workspaceId])).rows[0].id;
  await pool.query("INSERT INTO certificate_issuer_versions(workspace_id,issuer_id,version,ca_config,template,transport,ca_key_sha256,confirmed_at) VALUES($1,$2,1,$3,$4,'dcom',$5,NOW())", [workspaceId, issuerId, CA, TEMPLATE, KEY]);
  const agentId = (await pool.query("INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,declared_target_selectors) VALUES($1,$2,'Admission agent','0.18.0','1.0.0',$3,$4,'active',$5::jsonb) RETURNING id",
    [workspaceId, "agent-" + randomUUID(), "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex"), JSON.stringify([TARGET.reference])])).rows[0].id;
  await pool.query(`UPDATE certops_agents SET platform='win32',supported_operations='["renew","adcs-preflight","continue-enrollment"]'::jsonb,
    declared_capabilities=$2::jsonb,capabilities_updated_at=NOW() WHERE id=$1`,
    [agentId, JSON.stringify(["windows-store-only-adcs-v1", "adcs-enroll-v1", "evidence-claim-binding-v1"])]);
  await pool.query("INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,assigned_agent_id,result_metadata) VALUES($1,'external',$2,'adcs-preflight','succeeded',$3,$4::jsonb)", [workspaceId, issuerId, agentId, JSON.stringify({ preflightVerdict: { templateCheck: "safe", caCheck: "safe", caConfig: CA, template: TEMPLATE, caKeySha256s: [KEY] } })]);
  const profile = await profiles.createAdcsRenewalProfile({ dbPool: pool, workspaceId, actorUserId: actor,
    body: { name: "Admission", issuerId, keyAlgorithm: "rsa", keySize: 2048, target: TARGET } });
  const certificate = (await pool.query("INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode) VALUES($1,'agent_filesystem',$2,$3,'Admission','app.example.com',NOW(),'discovered',NOW()+interval '10 days',$4,'agent-local') RETURNING *", [workspaceId, randomUUID(), randomBytes(32).toString("hex"), profile.id])).rows[0];
  const publicMetadata = (await pool.query("SELECT public_metadata FROM certificate_profiles WHERE id=$1", [profile.id])).rows[0].public_metadata;
  return { workspaceId, issuerId, actor, agentId, certificate, profile, publicMetadata };
}
function manual(f, overrides = {}) {
  return enrollments.createEnrollment({ client: pool, workspaceId: f.workspaceId, issuerId: f.issuerId,
    certificateId: f.certificate.id, agentId: f.agentId, target: TARGET, authorizedDnsNames: [TARGET.reference],
    keyAlgorithm: "rsa", keySize: 2048, actorUserId: f.actor, audit: async () => {}, ...overrides });
}
function automatic(f, dbPool = pool, mode = "real") {
  return scheduler.createAutomaticAdcsRenewal({ dbPool, certificate: { ...f.certificate,
    profile_issuer_id: f.issuerId, profile_public_metadata: f.publicMetadata }, mode,
    env: { CERTOPS_ENABLED: "true" }, auditWriter: async () => {} });
}
async function duplicateObservation(f) {
  return (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Second location','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING *`,
  [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256, f.certificate.not_after, f.profile.id])).rows[0];
}
async function count(f) {
  return Number((await pool.query("SELECT count(*) FROM certificate_enrollments WHERE workspace_id=$1 AND certificate_id=$2", [f.workspaceId, f.certificate.id])).rows[0].count);
}
test("a rejected unsafe IIS continuation is not recreated by a due installation retry", async () => {
  const f = await fixture();
  const first = await manual(f);
  await pool.query("UPDATE certificate_jobs SET status='awaiting_issuer' WHERE id=$1", [first.jobId]);
  await pool.query("UPDATE certificate_enrollments SET state='installing', next_poll_at=NOW()-interval '1 minute' WHERE id=$1", [first.enrollmentId]);
  const initial = await enrollments.scheduleDueEnrollments({ client: pool });
  const continuation = initial.find(row => row.enrollmentId === first.enrollmentId);
  assert.ok(continuation);
  assert.equal((await pool.query('SELECT operation FROM certificate_jobs WHERE id=$1', [continuation.jobId])).rows[0].operation, 'continue-enrollment');
  await pool.query("UPDATE certificate_jobs SET status='rejected', error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE' WHERE id=$1", [continuation.jobId]);
  await pool.query("UPDATE certificate_enrollments SET next_poll_at=NOW()-interval '1 minute' WHERE id=$1", [first.enrollmentId]);
  const scheduled = await enrollments.scheduleDueEnrollments({ client: pool });
  assert.equal(scheduled.some(row => row.enrollmentId === first.enrollmentId), false);
  const state = (await pool.query('SELECT next_poll_at,last_error_code FROM certificate_enrollments WHERE id=$1', [first.enrollmentId])).rows[0];
  assert.equal(state.next_poll_at, null);
  assert.equal(state.last_error_code, 'CERTOPS_IIS_REASSOCIATION_UNSAFE');
  const recoverable = await fixture();
  const other = await manual(recoverable);
  await pool.query("UPDATE certificate_jobs SET status='rejected', error_code='ADCS_UNREACHABLE' WHERE id=$1", [other.jobId]);
  await pool.query("UPDATE certificate_enrollments SET state='installing', next_poll_at=NOW()-interval '1 minute' WHERE id=$1", [other.enrollmentId]);
  const retry = await enrollments.scheduleDueEnrollments({ client: pool });
  assert.equal(retry.some(row => row.enrollmentId === other.enrollmentId), true);
});
test("AD CS enrollment retains an explicit IIS IP in its job target", async () => {
  const f = await fixture();
  await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"iis-explicit-ip-v1\"]'::jsonb WHERE id=$1", [f.agentId]);
  const target = { ...TARGET, binding: { ...TARGET.binding, address: "192.0.2.10" } };
  const result = await manual(f, { target });
  const row = (await pool.query("SELECT payload FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [f.workspaceId, result.jobId])).rows[0];
  assert.equal(row.payload.target.binding.address, "192.0.2.10");
});
test("explicit-IP topology adoption uses fresh owner observation and one authorized SAN", async () => {
  const f = await fixture();
  const agent = (await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"iis-explicit-ip-v1\"]'::jsonb WHERE id=$1 RETURNING agent_id", [f.agentId])).rows[0];
  await pool.query("UPDATE managed_certificates SET subject_alt_names=ARRAY['app.example.com'] WHERE id=$1", [f.certificate.id]);
  const target = (await pool.query(`INSERT INTO certificate_targets(workspace_id,name,target_type,source,source_ref,location_kind,
    deployment_reference,windows_store,windows_site,windows_port,public_metadata)
    VALUES($1,'IIS','windows-iis','agent_windows',$2,'iis_binding','iis://Shop:443','WebHosting','Shop',443,$3::jsonb) RETURNING id`,
  [f.workspaceId,randomUUID(),JSON.stringify({ agentId:agent.agent_id,observationOnly:true,keyPresent:true,boundAddress:'192.0.2.10' })])).rows[0];
  await pool.query(`INSERT INTO certificate_instances(workspace_id,managed_certificate_id,target_id,status,source,source_ref,
    location_kind,observed_fingerprint_sha256,observed_at,captured_at,presence_state)
    VALUES($1,$2,$3,'discovered','agent_windows',$4,'iis_binding',$5,NOW(),NOW(),'confirmed_present')`,
  [f.workspaceId,f.certificate.id,target.id,randomUUID(),f.certificate.fingerprint_sha256]);
  const { loadWindowsRenewalTopology } = require('../../apps/api/services/certops/renewalAdoption');
  const input = { db:pool,workspaceId:f.workspaceId,certificateId:f.certificate.id,deployedAgentId:f.agentId };
  const topology = await loadWindowsRenewalTopology(input);
  assert.equal(topology.target.reference,'app.example.com');
  assert.equal(topology.target.binding.address,'192.0.2.10');
  await pool.query("UPDATE certificate_targets SET public_metadata=jsonb_set(public_metadata,'{agentId}',to_jsonb('other-agent'::text)) WHERE id=$1", [target.id]);
  assert.equal(await loadWindowsRenewalTopology(input),null);
});
test("AD CS enrollment rejects an explicit IP combined with SNI before creating a job", async () => {
  const f = await fixture();
  const target = { ...TARGET, binding: { ...TARGET.binding, address: "192.0.2.10", sniHost: "app.example.com" } };
  assert.throws(() => manual(f, { target }), error => error.code === 'CERTOPS_SNAPSHOT_INVALID');
  assert.equal(await count(f), 0);
});
test("automatic explicit-IP renewal requires the qualified owning agent", async () => {
  const f = await fixture();
  f.publicMetadata.renewalProfile.target.binding.address = "192.0.2.10";
  f.certificate.deployed_agent_id = f.agentId;
  await assert.rejects(automatic(f), error => error.code === 'CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE');
  await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"iis-explicit-ip-v1\"]'::jsonb WHERE id=$1", [f.agentId]);
  const result = await automatic(f);
  assert.equal(result.created, true);
  const row = (await pool.query("SELECT assigned_agent_id,payload FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [f.workspaceId, result.job.id])).rows[0];
  assert.equal(row.assigned_agent_id, f.agentId);
  assert.equal(row.payload.target.binding.address, "192.0.2.10");
});
test("automatic explicit-IP renewal never selects another agent with a fresh CA check", async () => {
  const f = await fixture();
  f.publicMetadata.renewalProfile.target.binding.address = "192.0.2.10";
  f.certificate.deployed_agent_id = f.agentId;
  await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"iis-explicit-ip-v1\"]'::jsonb WHERE id=$1", [f.agentId]);
  const otherId = (await pool.query(`INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,
    credential_prefix,credential_hash,status,platform,last_seen_at,declared_target_selectors,declared_capabilities,capabilities_updated_at)
    SELECT workspace_id,$2,'Other agent',agent_version,protocol_version,$3,$4,'active','win32',NOW(),
      declared_target_selectors,declared_capabilities,NOW() FROM certops_agents WHERE id=$1 RETURNING id`,
  [f.agentId, 'agent-'+randomUUID(), 'ttagent_'+randomBytes(8).toString('hex'), randomBytes(32).toString('hex')])).rows[0].id;
  await pool.query(`INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,assigned_agent_id,result_metadata)
    SELECT workspace_id,subject_type,subject_id,operation,status,$2,result_metadata FROM certificate_jobs
    WHERE workspace_id=$1 AND assigned_agent_id=$3 AND operation='adcs-preflight'`, [f.workspaceId, otherId, f.agentId]);
  await pool.query("UPDATE certificate_jobs SET status='failed' WHERE workspace_id=$1 AND assigned_agent_id=$2 AND operation='adcs-preflight'", [f.workspaceId,f.agentId]);
  await assert.rejects(automatic(f), error => ['CERTOPS_ADCS_AGENT_NOT_PREPARED', 'CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE'].includes(error.code));
  const renewalJobs = await pool.query("SELECT id FROM certificate_jobs WHERE workspace_id=$1 AND operation='renew'", [f.workspaceId]);
  assert.equal(renewalJobs.rows.length, 0);
});
test("distinct IIS IP listeners on one port do not share an enrollment lock", async () => {
  const f = await fixture();
  await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"iis-explicit-ip-v1\"]'::jsonb WHERE id=$1", [f.agentId]);
  const second = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Second listener','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING id`,
  [f.workspaceId, randomUUID(), randomBytes(32).toString('hex'), f.certificate.not_after, f.profile.id])).rows[0];
  const firstTarget = { ...TARGET, binding: { ...TARGET.binding, address: '192.0.2.10' } };
  const secondTarget = { ...TARGET, binding: { ...TARGET.binding, address: '192.0.2.11' } };
  const [first, other] = await Promise.all([manual(f, { target: firstTarget }),
    manual(f, { certificateId: second.id, target: secondTarget })]);
  assert.ok(first.enrollmentId);
  assert.ok(other.enrollmentId);
});
test("equivalent IPv6 listener spellings cannot enroll concurrently", async () => {
  const f = await fixture();
  await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"iis-explicit-ip-v1\"]'::jsonb WHERE id=$1", [f.agentId]);
  const second = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Second listener','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING id`,
  [f.workspaceId, randomUUID(), randomBytes(32).toString('hex'), f.certificate.not_after, f.profile.id])).rows[0];
  const target = address => ({ ...TARGET, binding: { ...TARGET.binding, address } });
  const results = await Promise.allSettled([manual(f, { target: target('2001:db8::1') }),
    manual(f, { certificateId: second.id, target: target('2001:0db8:0:0:0:0:0:1') })]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.find(result => result.status === 'rejected').reason.code, 'CERTOPS_ENROLLMENT_OPEN');
});
test("manual concurrent mixed-case admission creates one enrollment and one job", async () => {
  const f = await fixture();
  const results = await Promise.allSettled([manual(f), manual(f, { workspaceId: f.workspaceId.toUpperCase(), certificateId: f.certificate.id.toUpperCase() })]);
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
  assert.equal(results.find(result => result.status === "rejected").reason.code, "CERTOPS_ENROLLMENT_OPEN");
  assert.equal(await count(f), 1);
  assert.equal(Number((await pool.query("SELECT count(*) FROM certificate_jobs WHERE workspace_id=$1 AND operation='renew'", [f.workspaceId])).rows[0].count), 1);
});
test("two registrations cannot enroll the same IIS binding concurrently or renew the same fingerprint again", async () => {
  const f = await fixture();
  const second = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Second location','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING *`,
  [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256, f.certificate.not_after, f.profile.id])).rows[0];
  const results = await Promise.allSettled([manual(f), manual(f, { certificateId: second.id })]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.find(result => result.status === 'rejected').reason.code, 'CERTOPS_ENROLLMENT_OPEN');
  const winner = results.find(result => result.status === 'fulfilled').value;
  await pool.query("UPDATE certificate_enrollments SET state='installed', installed_at=NOW() WHERE id=$1", [winner.enrollmentId]);
  const loser = results[0].status === 'fulfilled' ? second : f.certificate;
  const winnerCertificate = results[0].status === 'fulfilled' ? f.certificate : second;
  await pool.query("UPDATE managed_certificates SET fingerprint_sha256=$2, identity_observed_at=NOW() WHERE id=$1", [winnerCertificate.id, randomBytes(32).toString('hex')]);
  const automaticLoser = { ...f, certificate: loser };
  assert.equal((await automatic(automaticLoser)).created, false);
  // A different binding remains an independent destination.
  const otherTarget = { ...TARGET, binding: { ...TARGET.binding, port: 8443 } };
  assert.ok((await manual(f, { certificateId: loser.id, target: otherTarget })).enrollmentId);
});

test("IIS admission locks the physical selector on one agent, not a site label or another server", async () => {
  const f = await fixture();
  const second = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Second','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING *`,
  [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256, f.certificate.not_after, f.profile.id])).rows[0];
  await manual(f);
  const aliasTarget = { ...TARGET, reference: 'alias.example.com', binding: { ...TARGET.binding, site: 'Another Site' } };
  await assert.rejects(manual(f, { certificateId: second.id, target: aliasTarget,
    authorizedDnsNames: [aliasTarget.reference] }), error => error.code === 'CERTOPS_ENROLLMENT_OPEN');
  const otherAgent = (await pool.query(`INSERT INTO certops_agents
    (workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,declared_target_selectors)
    VALUES($1,$2,'Other agent','0.18.0','1.0.0',$3,$4,'active',$5::jsonb) RETURNING id`,
  [f.workspaceId, 'agent-' + randomUUID(), 'ttagent_' + randomBytes(8).toString('hex'), randomBytes(32).toString('hex'), JSON.stringify([TARGET.reference])])).rows[0].id;
  await pool.query("INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,assigned_agent_id,result_metadata) VALUES($1,'external',$2,'adcs-preflight','succeeded',$3,$4::jsonb)",
    [f.workspaceId, f.issuerId, otherAgent, JSON.stringify({ preflightVerdict: { templateCheck: 'safe', caCheck: 'safe', caConfig: CA, template: TEMPLATE, caKeySha256s: [KEY] } })]);
  assert.ok((await manual(f, { certificateId: second.id, agentId: otherAgent })).enrollmentId);
});

test("concurrent aliases for one IIS selector admit only one enrollment", async () => {
  const f = await fixture();
  const second = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Second','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING *`,
  [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256, f.certificate.not_after, f.profile.id])).rows[0];
  const aliasTarget = { ...TARGET, reference: 'alias.example.com', binding: { ...TARGET.binding, site: 'Other Site' } };
  const results = await Promise.allSettled([manual(f), manual(f, { certificateId: second.id,
    target: aliasTarget, authorizedDnsNames: [aliasTarget.reference] })]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.find(result => result.status === 'rejected').reason.code, 'CERTOPS_ENROLLMENT_OPEN');
});

test("SNI hostnames have separate selectors but site aliases of one SNI host conflict", async () => {
  const f = await fixture();
  const makeCertificate = async () => (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,identity_observed_at,status,not_after,profile_id,key_mode)
    VALUES($1,'agent_filesystem',$2,$3,'Additional','app.example.com',NOW(),'discovered',$4,$5,'agent-local') RETURNING *`,
  [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256, f.certificate.not_after, f.profile.id])).rows[0];
  const second = await makeCertificate();
  const third = await makeCertificate();
  const firstTarget = { ...TARGET, binding: { ...TARGET.binding, sniHost: 'a.example.com' } };
  const aliasTarget = { ...firstTarget, binding: { ...firstTarget.binding, site: 'Other Site', sniHost: 'A.EXAMPLE.COM' } };
  const otherTarget = { ...firstTarget, binding: { ...firstTarget.binding, sniHost: 'b.example.com' } };
  await manual(f, { target: firstTarget });
  await assert.rejects(manual(f, { certificateId: second.id, target: aliasTarget }), error => error.code === 'CERTOPS_ENROLLMENT_OPEN');
  assert.ok((await manual(f, { certificateId: third.id, target: otherTarget })).enrollmentId);
});

test("one IIS binding excludes duplicate registrations during enrollment and after automatic replacement", async () => {
  const f = await fixture();
  const second = await duplicateObservation(f);
  const target = {
    ...TARGET, reference: TARGET.reference.toUpperCase(),
    binding: { ...TARGET.binding, site: TARGET.binding.site.toUpperCase() },
  };
  const results = await Promise.allSettled([manual(f), manual(f, { certificateId: second.id, target })]);
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
  assert.equal(results.find(result => result.status === "rejected").reason.code, "CERTOPS_ENROLLMENT_OPEN");
  const winner = results.find(result => result.status === "fulfilled").value;
  const [replaced, unchanged] = results[0].status === "fulfilled" ? [f.certificate, second] : [second, f.certificate];
  await pool.query("UPDATE certificate_enrollments SET state='installed', installed_at=NOW() WHERE id=$1", [winner.enrollmentId]);
  await pool.query("UPDATE managed_certificates SET fingerprint_sha256=$2, identity_observed_at=NOW() WHERE id=$1", [replaced.id, randomBytes(32).toString("hex")]);
  assert.equal((await automatic({ ...f, certificate: unchanged })).created, false);
  const otherPort = { ...TARGET, binding: { ...TARGET.binding, port: 8443 } };
  assert.ok((await manual(f, { certificateId: unchanged.id, target: otherPort })).enrollmentId);
});
test("the same enrollment fields on two agents identify different IIS bindings", async () => {
  const f = await fixture();
  const second = await duplicateObservation(f);
  const otherAgent = (await pool.query(`INSERT INTO certops_agents
    (workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,declared_target_selectors)
    SELECT workspace_id,$2,'Second agent',agent_version,protocol_version,$3,$4,'active',declared_target_selectors
      FROM certops_agents WHERE id=$1 RETURNING id`,
  [f.agentId, "agent-" + randomUUID(), "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex")])).rows[0].id;
  await manual(f);
  assert.ok((await manual(f, { certificateId: second.id, agentId: otherAgent })).enrollmentId);
});
test("a terminal denial on another registration does not prevent automatic renewal", async () => {
  const f = await fixture();
  const second = await duplicateObservation(f);
  const denied = await manual(f, { source: "automation", env: { CERTOPS_ENABLED: "true" } });
  await pool.query("UPDATE certificate_enrollments SET state='denied' WHERE id=$1", [denied.enrollmentId]);
  await pool.query("UPDATE certificate_jobs SET status='failed' WHERE id=$1", [denied.jobId]);
  assert.equal((await automatic({ ...f, certificate: second })).created, true);
});
test("manual and automatic admissions share the same transaction exclusion", async () => {
  const f = await fixture();
  const results = await Promise.allSettled([manual(f), automatic(f)]);
  for (const result of results) {
    if (result.status === "rejected") assert.equal(result.reason.code, "CERTOPS_ENROLLMENT_OPEN");
  }
  assert.equal(await count(f), 1);
  assert.equal(Number((await pool.query("SELECT count(*) FROM certificate_jobs WHERE workspace_id=$1 AND operation='renew'", [f.workspaceId])).rows[0].count), 1);
});

test("automatic renewal retries a dry-run refusal on the same unsubmitted enrollment only once", async () => {
  const f = await fixture();
  const first = await automatic(f);
  const jobId = first.job.id;
  const refusal = 'refusing mode:"real" job because local execution.dryRun is true; set execution.dryRun to false to perform real side effects, or ask the control plane for a mode:"dry_run" job';
  await pool.query("UPDATE certificate_jobs SET status='blocked', error_code='AGENT_RESULT_BLOCKED', error_message=$2, updated_at=NOW()-interval '20 minutes' WHERE id=$1", [jobId, refusal]);
  const preview = await automatic(f, pool, "dry_run");
  assert.equal(preview.created, false);
  const afterPreview = (await pool.query("SELECT id,mode,status FROM certificate_jobs WHERE workspace_id=$1 AND operation='renew'", [f.workspaceId])).rows;
  assert.deepEqual(afterPreview, [{ id: jobId, mode: "real", status: "blocked" }]);
  const results = await Promise.all([automatic(f), automatic(f)]);
  assert.equal(results.filter(result => result.created).length, 1);
  assert.equal(await count(f), 1);
  const jobs = (await pool.query("SELECT id, status, enrollment_id FROM certificate_jobs WHERE workspace_id=$1 AND operation='renew' ORDER BY created_at", [f.workspaceId])).rows;
  assert.equal(jobs.length, 2);
  assert.equal(jobs[0].enrollment_id, jobs[1].enrollment_id);
  assert.equal(jobs[1].status, 'pending');
});

test("automatic renewal never retries uncertain submissions or other failures", async () => {
  const refusal = 'refusing mode:"real" job because local execution.dryRun is true; set execution.dryRun to false to perform real side effects, or ask the control plane for a mode:"dry_run" job';
  for (const scenario of [
    { state: 'submission_uncertain', message: refusal, age: '20 minutes' },
    { state: 'requested', message: 'AD CS request outcome is unknown', age: '20 minutes' },
    { state: 'requested', message: refusal, age: '1 minute' },
  ]) {
    const f = await fixture(), first = await automatic(f);
    await pool.query("UPDATE certificate_jobs SET status='blocked', error_code='AGENT_RESULT_BLOCKED', error_message=$2, updated_at=NOW()-$3::interval WHERE id=$1", [first.job.id, scenario.message, scenario.age]);
    await pool.query("UPDATE certificate_enrollments SET state=$2 WHERE current_job_id=$1", [first.job.id, scenario.state]);
    assert.equal((await automatic(f)).created, false, JSON.stringify(scenario));
    assert.equal(Number((await pool.query("SELECT count(*) FROM certificate_jobs WHERE workspace_id=$1 AND operation='renew'", [f.workspaceId])).rows[0].count), 1);
  }
});

test("dry-run retry respects a newly enabled workspace approval policy", async () => {
  const f = await fixture(), first = await automatic(f);
  const refusal = 'refusing mode:"real" job because local execution.dryRun is true; set execution.dryRun to false to perform real side effects, or ask the control plane for a mode:"dry_run" job';
  await pool.query("UPDATE certificate_jobs SET status='blocked', error_code='AGENT_RESULT_BLOCKED', error_message=$2, updated_at=NOW()-interval '20 minutes' WHERE id=$1", [first.job.id, refusal]);
  await pool.query("UPDATE workspaces SET certops_require_approval_always=true WHERE id=$1", [f.workspaceId]);
  const retry = await automatic(f);
  assert.equal(retry.created, true);
  assert.equal((await pool.query("SELECT status FROM certificate_jobs WHERE id=$1", [retry.job.id])).rows[0].status, 'pending_approval');
});

test("dry-run retry refuses a changed renewal profile", async () => {
  const f = await fixture(), first = await automatic(f);
  const refusal = 'refusing mode:"real" job because local execution.dryRun is true; set execution.dryRun to false to perform real side effects, or ask the control plane for a mode:"dry_run" job';
  await pool.query("UPDATE certificate_jobs SET status='blocked', error_code='AGENT_RESULT_BLOCKED', error_message=$2, updated_at=NOW()-interval '20 minutes' WHERE id=$1", [first.job.id, refusal]);
  await pool.query("UPDATE certificate_profiles SET public_metadata=jsonb_set(public_metadata, '{renewalProfile,keySize}', '4096'::jsonb) WHERE id=$1", [f.profile.id]);
  assert.equal((await automatic(f)).created, false);
});

test("a terminal awaiting_issuer job does not reopen a pending enrollment; cancellation frees admission", async () => {
  const f = await fixture(), first = await manual(f);
  await pool.query("UPDATE certificate_enrollments SET state='pending_issuance' WHERE id=$1", [first.enrollmentId]);
  await pool.query("UPDATE certificate_jobs SET status='awaiting_issuer' WHERE id=$1", [first.jobId]);
  await assert.rejects(manual(f), error => error.code === "CERTOPS_ENROLLMENT_OPEN");
  assert.equal((await automatic(f)).created, false);
  await enrollments.cancelEnrollment({ client: pool, workspaceId: f.workspaceId, enrollmentId: first.enrollmentId, actorUserId: f.actor, audit: async () => {} });
  assert.notEqual((await manual(f)).enrollmentId, first.enrollmentId);
});
test("automatic admission losing its preliminary read race skips the manual winner", async () => {
  const f = await fixture();
  // Pause immediately after the real, empty preliminary read. Admit manual work
  // before automatic creation resumes; the transactional check must see it.
  let intercepted = false;
  const dbPool = { connect: (...args) => pool.connect(...args), get idleCount() { return pool.idleCount; },
    async query(sql, params) {
      const result = await pool.query(sql, params);
      if (!intercepted && sql.includes("FROM certificate_enrollments") && sql.includes("LIMIT 1")) {
        intercepted = true;
        await manual(f);
      }
      return result;
    } };
  const result = await automatic(f, dbPool);
  assert.equal(intercepted, true);
  assert.equal(result.created, false);
  assert.equal(await count(f), 1);
});
test("the enrollment HTTP route returns 409 for an already-open certificate", async () => {
  const f = await fixture();
  await manual(f);
  const express = require("../../apps/api/node_modules/express"), request = require("supertest");
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => { req.user = { id: f.actor }; req.authz = { workspaceRole: "admin" }; req.workspace = { id: f.workspaceId }; req.isAuthenticated = () => true; next(); });
  app.use(require("../../apps/api/routes/certops-enrollments"));
  const response = await request(app).post(`/api/v1/workspaces/${f.workspaceId}/certops/enrollments`).send({ issuerId: f.issuerId, certificateId: f.certificate.id, agentId: f.agentId, target: TARGET, authorizedDnsNames: [TARGET.reference], keyAlgorithm: "rsa", keySize: 2048 });
  assert.equal(response.status, 409, JSON.stringify(response.body));
  assert.equal(response.body.code, "CERTOPS_ENROLLMENT_OPEN");
});

test("store renewal leaves an endpoint's observed certificate and expiry alert intact", async () => {
  const f = await fixture();
  const endpointToken = (await pool.query(`INSERT INTO tokens(user_id,workspace_id,created_by,name,expiration,type,category,issuer,domains)
    VALUES($1,$2,$1,'Endpoint certificate','2026-11-10','ssl_cert','cert','old CA',ARRAY['app.example.com']) RETURNING id`, [f.actor, f.workspaceId])).rows[0].id;
  const monitor = (await pool.query(`INSERT INTO domain_monitors(workspace_id,url,created_by,token_id,ssl_fingerprint,ssl_valid_to)
    VALUES($1,'https://app.example.com',$2,$3,'old-fingerprint','2026-11-10') RETURNING id`, [f.workspaceId, f.actor, endpointToken])).rows[0].id;
  await pool.query(`INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,status)
    VALUES($1,$2,$3,30,'2026-11-01','pending')`, [f.actor, endpointToken, `token_expiry:${endpointToken}:30`]);
  await pool.query("UPDATE managed_certificates SET token_id=$1 WHERE id=$2", [endpointToken, f.certificate.id]);
  const { loadAssignedGroupIds, replaceAssetContactGroups } = require("../../apps/api/src/shared/replaceAssetContactGroups");
  const assignment = { workspaceId: f.workspaceId, kind: "token" };
  await replaceAssetContactGroups({ ...assignment, client: pool, assetId: endpointToken, ids: ["ops", "alerts"] });
  const leaf = { commonName: "app.example.com", subjectAltNames: ["app.example.com"], issuer: "new CA", serialNumber: "2", notAfter: new Date("2027-11-10T00:00:00Z") };
  const link = require("../../apps/api/services/certops/inventory").linkReconciledCertificateToken;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await require("../../apps/api/services/certops/inventory").acquireManagedCertificateImportLock(client, f.workspaceId);
    const competing = await pool.connect();
    try {
      await competing.query("BEGIN");
      const probe = await competing.query("SELECT pg_try_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text)) AS acquired", [f.workspaceId]);
      assert.equal(probe.rows[0].acquired, false);
      await competing.query("ROLLBACK");
    } finally { competing.release(); }
    await client.query("UPDATE managed_certificates SET fingerprint_sha256=$1,not_after=$2 WHERE id=$3", [randomBytes(32).toString("hex"), leaf.notAfter, f.certificate.id]);
    const newToken = await link({ client, workspaceId: f.workspaceId, certificateId: f.certificate.id, certificate: leaf, existingTokenId: endpointToken, isolateFromEndpoint: true });
    assert.notEqual(newToken, endpointToken);
    assert.equal(await link({ client, workspaceId: f.workspaceId, certificateId: f.certificate.id, certificate: leaf, existingTokenId: newToken, isolateFromEndpoint: true }), newToken);
    for (const assetId of [endpointToken, newToken]) {
      const groups = await loadAssignedGroupIds({ ...assignment, client, assetId });
      assert.deepEqual(groups.sort(), ["alerts", "ops"]);
      const mirror = await client.query("SELECT contact_group_id FROM tokens WHERE id=$1", [assetId]);
      assert.equal(mirror.rows[0].contact_group_id, "alerts");
    }
    await client.query("COMMIT");
    const old = (await pool.query("SELECT expiration::text,issuer FROM tokens WHERE id=$1", [endpointToken])).rows[0];
    assert.deepEqual(old, { expiration: "2026-11-10", issuer: "old CA" });
    const served = (await pool.query("SELECT ssl_fingerprint,ssl_valid_to::date::text AS expiry FROM domain_monitors WHERE id=$1", [monitor])).rows[0];
    assert.deepEqual(served, { ssl_fingerprint: "old-fingerprint", expiry: "2026-11-10" });
    assert.equal((await pool.query("SELECT status FROM alert_queue WHERE token_id=$1", [endpointToken])).rows[0].status, "pending");
    assert.equal((await pool.query("SELECT expiration::text FROM tokens WHERE id=$1", [newToken])).rows[0].expiration, "2027-11-10");
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
});

test("store renewal separates tokens linked through targets, instances or other observations", async () => {
  const link = require("../../apps/api/services/certops/inventory").linkReconciledCertificateToken;
  for (const kind of ["target", "instance", "inventory", "other_observation"]) {
    const f = await fixture();
    const oldToken = (await pool.query(`INSERT INTO tokens(user_id,workspace_id,created_by,name,expiration,type,category)
      VALUES($1,$2,$1,'Observed certificate','2026-11-10','ssl_cert','cert') RETURNING id`, [f.actor, f.workspaceId])).rows[0].id;
    if (kind === "other_observation") {
      await pool.query(`INSERT INTO managed_certificates(workspace_id,source,status,name,token_id,fingerprint_sha256)
        VALUES($1,'agent_filesystem','discovered','Other observation',$2,$3)`, [f.workspaceId, oldToken, randomBytes(32).toString("hex")]);
    } else if (kind === "inventory") {
      const monitor = (await pool.query(`INSERT INTO domain_monitors(workspace_id,url,created_by) VALUES($1,'https://inventory.example.com',$2) RETURNING id`, [f.workspaceId, f.actor])).rows[0].id;
      await pool.query(`INSERT INTO managed_certificates(workspace_id,source,source_ref,status,name,token_id,fingerprint_sha256)
        VALUES($1,'endpoint_monitor',$2,'discovered','Endpoint',$3,$4)`, [f.workspaceId, monitor, oldToken, randomBytes(32).toString("hex")]);
    } else {
      const target = (await pool.query(`INSERT INTO certificate_targets(workspace_id,name,target_type,token_id)
        VALUES($1,'Endpoint','domain',$2) RETURNING id`, [f.workspaceId, kind === "target" ? oldToken : null])).rows[0].id;
      if (kind === "instance") await pool.query(`INSERT INTO certificate_instances(workspace_id,managed_certificate_id,target_id,token_id)
        VALUES($1,$2,$3,$4)`, [f.workspaceId, f.certificate.id, target, oldToken]);
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const newToken = await link({ client, workspaceId: f.workspaceId, certificateId: f.certificate.id,
        certificate: { commonName: "app.example.com", notAfter: new Date("2027-11-10T00:00:00Z") }, existingTokenId: oldToken, isolateFromEndpoint: true });
      assert.notEqual(newToken, oldToken, kind);
      await client.query("COMMIT");
      assert.equal((await pool.query("SELECT expiration::text FROM tokens WHERE id=$1", [oldToken])).rows[0].expiration, "2026-11-10", kind);
    } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  }
});

test("claim-bound store evidence gates renewal and preserves the endpoint alert", async () => {
  const f = await fixture();
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const oldToken = (await pool.query(`INSERT INTO tokens(user_id,workspace_id,created_by,name,expiration,type,category)
    VALUES($1,$2,$1,'Endpoint certificate','2026-11-10','ssl_cert','cert') RETURNING id`, [f.actor, f.workspaceId])).rows[0].id;
  const monitor = (await pool.query(`INSERT INTO domain_monitors(workspace_id,url,created_by,token_id,ssl_fingerprint,ssl_valid_to)
    VALUES($1,'https://app.example.com',$2,$3,'old','2026-11-10') RETURNING id`, [f.workspaceId, f.actor, oldToken])).rows[0].id;
  await pool.query(`INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,status)
    VALUES($1,$2,$3,30,'2026-11-01','pending')`, [f.actor, oldToken, `token_expiry:${oldToken}:30`]);
  await pool.query("UPDATE managed_certificates SET token_id=$1,deployed_agent_id=$2,key_mode='os-store-managed' WHERE id=$3", [oldToken, f.agentId, f.certificate.id]);
  const enrollment = await manual(f, { target });
  const claim = randomUUID();
  await pool.query("UPDATE certificate_jobs SET claim_id=$1,claimed_by_agent_id=$2 WHERE id=$3", [claim, f.agentId, enrollment.jobId]);
  const job = (await pool.query("SELECT * FROM certificate_jobs WHERE id=$1", [enrollment.jobId])).rows[0];
  const destinationSha256 = require("node:crypto").createHash("sha256").update(JSON.stringify(target)).digest("hex");
  const fingerprint = randomBytes(32).toString("hex");
  const proof = { step: "store-verify", enrollmentId: enrollment.enrollmentId, destinationType: target.type,
    destinationSha256, store: "LocalMachine\\My", keyPossessionVerified: true, machineKey: true, nonExportable: true,
    fingerprintSha256: fingerprint, validTo: "2027-11-10T00:00:00.000Z", issuer: "new CA" };
  const evidence = (await pool.query(`INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata)
    VALUES($1,$2,'validation.passed',$3,$4::jsonb) RETURNING id`, [f.workspaceId, job.id, claim, JSON.stringify({ ...proof, destinationSha256: "00".repeat(32) })])).rows[0].id;
  const refresh = require("../../apps/api/services/certops/agentDispatch")._test.refreshRenewedCertificateEvidence;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const options = { client, workspaceId: f.workspaceId, job, agent: { id: f.agentId }, auditWriter: async () => {} };
    assert.equal((await refresh(options)).refreshed, false);
    assert.equal((await client.query("SELECT fingerprint_sha256 FROM managed_certificates WHERE id=$1", [f.certificate.id])).rows[0].fingerprint_sha256, f.certificate.fingerprint_sha256);
    await client.query("UPDATE certificate_evidence SET metadata=$2::jsonb WHERE id=$1", [evidence, JSON.stringify(proof)]);
    assert.equal((await refresh(options)).refreshed, true);
    const updated = (await client.query("SELECT fingerprint_sha256,token_id FROM managed_certificates WHERE id=$1", [f.certificate.id])).rows[0];
    assert.equal(updated.fingerprint_sha256, fingerprint);
    assert.notEqual(updated.token_id, oldToken);
    await client.query("COMMIT");
    const observed = (await pool.query("SELECT ssl_fingerprint,ssl_valid_to::date::text AS expiry FROM domain_monitors WHERE id=$1", [monitor])).rows[0];
    assert.deepEqual(observed, { ssl_fingerprint: "old", expiry: "2026-11-10" });
    assert.equal((await pool.query("SELECT status FROM alert_queue WHERE token_id=$1", [oldToken])).rows[0].status, "pending");
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
});

test("replaying a committed AD CS store issue returns one job and enrollment", async () => {
  const f = await fixture();
  const { createManualCertificateJob } = require("../../apps/api/services/certops/workspaceKillSwitch");
  const { createCertificateIssuanceJob } = require("../../apps/api/services/certops/issuance");
  const idempotencyKey = randomUUID();
  const options = {
    dbPool: pool,
    workspaceId: f.workspaceId,
    actorUserId: f.actor,
    requestedByUserId: f.actor,
    jobCreator: createCertificateIssuanceJob,
    auditWriter: async () => {},
    operation: "issue",
    mode: "real",
    idempotencyKey,
    assignedAgentId: f.agentId,
    payload: {
      issuerId: f.issuerId,
      target: { type: "windows-cert-store", reference: TARGET.reference, store: "My" },
      automationEnabled: false,
      keyAlgorithm: "rsa",
      keySize: 2048,
    },
  };

  // Capture the committed job as a witness. The replay uses only the original
  // request because the operator lost the first response.
  const original = await createManualCertificateJob(options);
  assert.equal(original.created, true);
  const replay = await createManualCertificateJob(options);
  assert.equal(replay.created, false);
  assert.equal(replay.job.id, original.job.id);

  const jobs = await pool.query(
    "SELECT id, enrollment_id FROM certificate_jobs WHERE workspace_id=$1 AND operation='issue'",
    [f.workspaceId]
  );
  assert.deepEqual(jobs.rows, [{ id: original.job.id, enrollment_id: original.job.enrollmentId }]);
  const enrollmentsForWorkspace = await pool.query(
    "SELECT id FROM certificate_enrollments WHERE workspace_id=$1",
    [f.workspaceId]
  );
  assert.deepEqual(enrollmentsForWorkspace.rows, [{ id: original.job.enrollmentId }]);
  const certificates = await pool.query(
    "SELECT id FROM managed_certificates WHERE workspace_id=$1 AND source_ref=$2",
    [f.workspaceId, idempotencyKey]
  );
  assert.deepEqual(certificates.rows, [{ id: original.job.subjectId }]);
});

test("the setup guide counts a CA check only from an agent it may use", async () => {
  const f = await fixture();
  const { loadAdcsReality } = require("../../apps/api/services/onboarding/certopsReality");
  const checked = async (options) =>
    (await loadAdcsReality(pool, f.workspaceId, options)).issuers.find(i => i.id === f.issuerId).checkedAfterPin;
  const databaseNow = async () => (await pool.query("SELECT clock_timestamp() AS now")).rows[0].now;
  const beforeAgent = new Date((await databaseNow()).getTime() - 3600000);
  assert.equal(await checked({ since: beforeAgent }), true, "agent enrolled during the session");
  assert.equal(await checked(), true, "session without a start date");

  await new Promise(resolve => setTimeout(resolve, 5));
  const since = await databaseNow();
  assert.equal(await checked({ since }), false, "agent that was already there and was not chosen");
  assert.equal(await checked({ since, agentId: f.agentId }), true, "the same agent, chosen");

  const added = (await pool.query(`INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,
      credential_prefix,credential_hash,status) SELECT workspace_id,$2,'Second server',agent_version,protocol_version,$3,$4,status
      FROM certops_agents WHERE id=$1 RETURNING id`,
    [f.agentId, "agent-" + randomUUID(), "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex")])).rows[0].id;
  assert.equal(await checked({ since }), false, "new agent that has not checked the CA");
  const check = agentId => pool.query(`INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,assigned_agent_id,result_metadata)
    SELECT workspace_id,subject_type,subject_id,operation,status,$2::uuid,result_metadata FROM certificate_jobs
     WHERE workspace_id=$1 AND operation='adcs-preflight' ORDER BY created_at LIMIT 1`, [f.workspaceId, agentId]);
  await check(added);
  assert.equal(await checked({ since }), true, "new agent that checked the CA");
  // A later check on the first server must not hide the one of the new server.
  await check(f.agentId);
  assert.equal(await checked({ since }), true);
});

const DRY_RUN_REFUSAL = 'refusing mode:"real" job because local execution.dryRun is true; set execution.dryRun to false to perform real side effects, or ask the control plane for a mode:"dry_run" job';

async function requestStoreCertificate(f, requiresApproval) {
  const { createCertificateIssuanceJob } = require("../../apps/api/services/certops/issuance");
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const created = await createCertificateIssuanceJob({ client, workspaceId: f.workspaceId, operation: "issue", source: "api",
      mode: "real", idempotencyKey: randomUUID(), assignedAgentId: f.agentId, requestedByUserId: f.actor, requiresApproval,
      payload: { issuerId: f.issuerId, target, automationEnabled: false, keyAlgorithm: "rsa", keySize: 2048 } });
    await client.query("COMMIT");
    return created.job;
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
}

// Later attempts of an enrollment are jobs of their own.
async function addAttempt(first, status) {
  return (await pool.query(`INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,assigned_agent_id,enrollment_id)
    SELECT workspace_id,subject_type,subject_id,'continue-enrollment',$2,assigned_agent_id,enrollment_id FROM certificate_jobs WHERE id=$1 RETURNING id`,
  [first.id, status])).rows[0].id;
}

test("a store request that never left can be cancelled and requested again", async () => {
  const f = await fixture();
  const { rejectJob } = require("../../apps/api/services/certops/jobApprovals");
  const { loadAdcsReality } = require("../../apps/api/services/onboarding/certopsReality");
  const request = (requiresApproval) => requestStoreCertificate(f, requiresApproval);
  const seen = async (job) => (await loadAdcsReality(pool, f.workspaceId,
    { issueJobId: job.id, agentId: f.agentId, issuerId: f.issuerId })).storeIssuance;
  const cancel = (job) => enrollments.cancelEnrollment({ workspaceId: f.workspaceId, enrollmentId: job.enrollmentId, actorUserId: f.actor });

  const refused = await request(true);
  assert.deepEqual([(await seen(refused)).neverSubmitted, (await seen(refused)).awaitingApproval], [false, true], "still waiting for the approver");
  await rejectJob({ workspaceId: f.workspaceId, jobId: refused.id, approverUserId: f.actor, reason: "Wrong name" });
  const afterRefusal = await seen(refused);
  assert.deepEqual([afterRefusal.jobStatus, afterRefusal.enrollmentState, afterRefusal.neverSubmitted], ["rejected", "requested", true]);
  await cancel(refused);
  assert.deepEqual([(await seen(refused)).enrollmentState, (await seen(refused)).neverSubmitted], ["cancelled", false]);

  const blocked = await request(false);
  const stop = (message) => pool.query(`UPDATE certificate_jobs SET status='blocked',error_code='AGENT_RESULT_BLOCKED',error_message=$2,
    claimed_by_agent_id=$3,completed_at=NOW() WHERE id=$1`, [blocked.id, message, f.agentId]);
  await stop("lease renew aborted: lease expired");
  assert.equal((await seen(blocked)).neverSubmitted, false, "the agent may have reached the CA");
  await stop(DRY_RUN_REFUSAL);
  assert.equal((await seen(blocked)).neverSubmitted, true);
  await cancel(blocked);

  // Once the CA holds the request, its first job stays as it was and later
  // attempts are jobs of their own. A lost one must not look like progress.
  const held = await request(false);
  const move = (state, jobId, next) => pool.query("UPDATE certificate_enrollments SET state=$2,current_job_id=$3,next_poll_at=$4 WHERE id=$1",
    [held.enrollmentId, state, jobId, next]);
  await pool.query("UPDATE certificate_jobs SET status='awaiting_issuer',claimed_by_agent_id=$2 WHERE id=$1", [held.id, f.agentId]);
  await move("pending_issuance", held.id, new Date(Date.now() + 900000));
  assert.deepEqual([(await seen(held)).jobStatus, (await seen(held)).stalled], ["awaiting_issuer", false]);
  // Job approval holds the later attempts too: the CA is not the one to ask.
  await move("pending_issuance", await addAttempt(held, "pending_approval"), null);
  assert.deepEqual([(await seen(held)).jobStatus, (await seen(held)).awaitingApproval, (await seen(held)).stalled], ["awaiting_issuer", true, false]);
  const second = await addAttempt(held, "running");
  await move("installing", second, null);
  assert.equal((await seen(held)).stalled, false, "the later attempt is at work");
  await pool.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect' WHERE id=$1", [second]);
  assert.deepEqual([(await seen(held)).jobStatus, (await seen(held)).stalled, (await seen(held)).neverSubmitted], ["awaiting_issuer", true, false]);
  // Resuming an installation plans a date that the lost job leaves behind.
  await move("installing", second, new Date(Date.now() + 900000));
  assert.equal((await seen(held)).stalled, true, "the scheduler never replaces a lost job");
  const overdue = async () => (await loadAdcsReality(pool, f.workspaceId)).enrollments.overdue.count;
  await move("installing", second, new Date(Date.now() - 86400000));
  assert.equal(await overdue(), 0, "a worker cannot move it on");
  await pool.query("UPDATE certificate_jobs SET status='failed' WHERE id=$1", [second]);
  assert.equal(await overdue(), 1, "a worker should have resumed it");
  await move("cancelled", second, null);
  assert.equal((await seen(held)).stalled, false);

  const again = await request(false);
  assert.notEqual(again.enrollmentId, blocked.enrollmentId);
  assert.deepEqual([(await seen(again)).enrollmentState, (await seen(again)).neverSubmitted, (await seen(again)).stalled], ["requested", false, false]);
});

test("the enrollment list says when the CA may already have a request", async () => {
  const f = await fixture();
  const { rejectJob } = require("../../apps/api/services/certops/jobApprovals");
  const nothingSent = async (job) => (await enrollments.listEnrollments({ client: pool, workspaceId: f.workspaceId }))
    .items.find(item => item.id === job.enrollmentId).nothingSent;
  const taken = (id, status, message = null, uncertain = false) => pool.query(`UPDATE certificate_jobs SET status=$2,error_code=$3,error_message=$4,
    claimed_by_agent_id=$5,attempt_count=1,needs_operator_reconciliation=$6 WHERE id=$1`,
  [id, status, message && "AGENT_RESULT_" + status.toUpperCase(), message, f.agentId, uncertain]);
  const makeCurrent = (job, id) => pool.query("UPDATE certificate_enrollments SET current_job_id=$2 WHERE id=$1", [job.enrollmentId, id]);

  const refused = await requestStoreCertificate(f, true);
  assert.equal(await nothingSent(refused), true, "waiting for the approver");
  await rejectJob({ workspaceId: f.workspaceId, jobId: refused.id, approverUserId: f.actor, reason: "Wrong name" });
  assert.equal(await nothingSent(refused), true, "refused by the approver");

  const tried = await requestStoreCertificate(f, false);
  assert.equal(await nothingSent(tried), true, "waiting for the agent");
  for (const [status, message, uncertain] of [["claimed"], ["running"], ["failed", "lost the enrollment lock"],
    ["blocked", "lease renew aborted: lease expired"], ["blocked"], ["blocked", DRY_RUN_REFUSAL, true], ["orphaned_unknown_effect", null, true]]) {
    await taken(tried.id, status, message, uncertain);
    assert.equal(await nothingSent(tried), false, `${status} ${message || ""}`);
  }
  await pool.query("UPDATE certificate_jobs SET status='pending',claimed_by_agent_id=NULL,needs_operator_reconciliation=FALSE WHERE id=$1", [tried.id]);
  assert.equal(await nothingSent(tried), false, "queued again after an agent took it");

  // An agent in dry run refuses before it makes a key. The retry counts too.
  await taken(tried.id, "blocked", DRY_RUN_REFUSAL);
  assert.equal(await nothingSent(tried), true, "refused in dry run");
  const retry = await addAttempt(tried, "pending");
  await makeCurrent(tried, retry);
  assert.equal(await nothingSent(tried), true, "the retry waits for the agent");
  await taken(retry, "failed", "lost the enrollment lock");
  assert.equal(await nothingSent(tried), false, "the retry may have reached the CA");

  // The recovery is a new job that no agent has taken yet.
  await taken(tried.id, "orphaned_unknown_effect", null, true);
  await makeCurrent(tried, tried.id);
  const recovery = await enrollments.recoverOrphanedEnrollment({ client: pool, workspaceId: f.workspaceId, enrollmentId: tried.enrollmentId,
    orphanedJobId: tried.id, acknowledgeUnknownEffect: true, reason: "Checked on the CA", actorUserId: f.actor, env: { CERTOPS_ENABLED: "true" }, audit: async () => {} });
  assert.equal(recovery.created, true);
  assert.equal(await nothingSent(tried), false, "the lost job may have reached the CA");
});

test("the setup guide does not wait for a request that closed without a certificate", async () => {
  const f = await fixture();
  const { rejectJob } = require("../../apps/api/services/certops/jobApprovals");
  const { loadSessionCertificates } = require("../../apps/api/services/onboarding/certopsReality");
  const since = (await pool.query("SELECT clock_timestamp() AS now")).rows[0].now;
  const listed = async (certificateId) => (await loadSessionCertificates(pool, f.workspaceId, { since, adcsIssuerId: f.issuerId, agentId: f.agentId }))
    .some(item => item.certificateId === certificateId && item.source === "enrollment");
  const cancel = (job) => enrollments.cancelEnrollment({ workspaceId: f.workspaceId, enrollmentId: job.enrollmentId, actorUserId: f.actor });
  // The agent's answer to the first job, and the state it leaves behind.
  const answer = async (job, status, code, message, result) => {
    await pool.query(`UPDATE certificate_jobs SET status=$2,error_code=$3,error_message=$4,claimed_by_agent_id=$5,attempt_count=1,
      completed_at=NOW() WHERE id=$1`, [job.id, status, code, message, f.agentId]);
    if (result) await enrollments.recordEnrollmentResult(pool, { workspaceId: f.workspaceId, job: { enrollment_id: job.enrollmentId },
      enrollmentResult: { enrollmentId: job.enrollmentId, attempt: 1, ...result } });
  };

  const refused = await requestStoreCertificate(f, true);
  assert.equal(await listed(refused.subjectId), true, "waiting for the approver");
  await rejectJob({ workspaceId: f.workspaceId, jobId: refused.id, approverUserId: f.actor, reason: "Wrong name" });
  assert.equal(await listed(refused.subjectId), true, "refused, but still open");
  await cancel(refused);
  assert.equal(await listed(refused.subjectId), false, "closed before an agent took it");

  const blocked = await requestStoreCertificate(f, false);
  await answer(blocked, "blocked", "AGENT_RESULT_BLOCKED", DRY_RUN_REFUSAL);
  assert.equal(await listed(blocked.subjectId), true, "stopped in dry run, but still open");
  await cancel(blocked);
  assert.equal(await listed(blocked.subjectId), false, "closed after the dry-run refusal");

  const refusal = { state: "refused", errorCode: "ADCS_CA_CONFIG_UNSAFE" };
  const noRule = await requestStoreCertificate(f, false);
  await answer(noRule, "rejected", "issuer_not_allowlisted",
    "ADCS_CA_CONFIG_UNSAFE: Local enrollment rule refused before key generation and CA submission. [tt-adcs-no-key-no-submit-v1]", refusal);
  assert.equal(await listed(noRule.subjectId), false, "the agent has no rule for it");
  const unproven = await requestStoreCertificate(f, false);
  await answer(unproven, "rejected", "issuer_not_allowlisted", "ADCS_CA_CONFIG_UNSAFE: The template changed", refusal);
  assert.equal(await listed(unproven.subjectId), true, "refused without that proof");

  const denied = await requestStoreCertificate(f, false);
  await answer(denied, "failed", "AGENT_RESULT_FAILED", "CA denied the request", { state: "denied", caHresult: "0x80094012" });
  assert.equal(await listed(denied.subjectId), false, "denied by the CA");

  // The CA may have issued this one, so the guide still says that a record is missing.
  const lost = await requestStoreCertificate(f, false);
  await answer(lost, "blocked", "AGENT_RESULT_BLOCKED", "lease renew aborted: lease expired");
  await cancel(lost);
  assert.equal(await listed(lost.subjectId), true, "cancelled after an agent may have sent it");

  const installed = await requestStoreCertificate(f, false);
  await pool.query("UPDATE certificate_enrollments SET state='installed' WHERE id=$1", [installed.enrollmentId]);
  assert.equal(await listed(installed.subjectId), true, "installed, its record follows");

  // A certificate that is already in the inventory stays listed when its renewal is denied.
  const known = await fixture();
  const token = (await pool.query("INSERT INTO tokens(workspace_id,user_id,name,expiration,type,category) VALUES($1,$2,'app.example.com',NOW()+interval '10 days','ssl_cert','cert') RETURNING id",
    [known.workspaceId, known.actor])).rows[0].id;
  await pool.query("UPDATE managed_certificates SET token_id=$2,profile_id=NULL WHERE id=$1", [known.certificate.id, token]);
  const renewal = await manual(known);
  await pool.query("UPDATE certificate_enrollments SET state='denied' WHERE id=$1", [renewal.enrollmentId]);
  assert.deepEqual(await loadSessionCertificates(pool, known.workspaceId, { since }),
    [{ certificateId: known.certificate.id, tokenId: token, source: "enrollment" }]);
});

test("first store issuance remains tracking-only on proof replay until explicit renewal consent", async () => {
  const f = await fixture();
  // The common fixture has an unrelated due automatic certificate.
  await pool.query("UPDATE managed_certificates SET not_after=NOW()+interval '1 year' WHERE id=$1", [f.certificate.id]);
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const createIssue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const refresh = require("../../apps/api/services/certops/agentDispatch")._test.reconcileProvisionedCertificate;
  const client = await pool.connect();
  let certificateId, enrollmentId, job;
  try {
    await client.query("BEGIN");
    const created = await createIssue({ client, workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real",
      idempotencyKey: randomUUID(), assignedAgentId: f.agentId, requestedByUserId: f.actor,
      payload: { issuerId: f.issuerId, target, automationEnabled: false, keyAlgorithm: "rsa", keySize: 2048 } });
    certificateId = created.job.subjectId;
    enrollmentId = created.job.enrollmentId;
    const reality = require("../../apps/api/services/onboarding/certopsReality").loadAdcsReality;
    const requested = await reality(client, f.workspaceId, { issueJobId: created.job.id, agentId: f.agentId, issuerId: f.issuerId });
    assert.equal(requested.storeIssuance.requested, true);
    assert.equal(requested.storeIssuance.installed, false);
    const claim = randomUUID();
    await client.query("UPDATE certificate_jobs SET claim_id=$1,claimed_by_agent_id=$2 WHERE id=$3", [claim, f.agentId, created.job.id]);
    job = (await client.query("SELECT * FROM certificate_jobs WHERE id=$1", [created.job.id])).rows[0];
    const destinationSha256 = require("node:crypto").createHash("sha256").update(JSON.stringify(target)).digest("hex");
    const proof = { step: "store-verify", enrollmentId, destinationType: target.type, destinationSha256,
      store: "LocalMachine\\My", keyPossessionVerified: true, machineKey: true, nonExportable: true,
      fingerprintSha256: randomBytes(32).toString("hex"), validTo: new Date(Date.now() + 86400000).toISOString(), issuer: "AD CS" };
    await client.query(`INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata)
      VALUES($1,$2,'validation.passed',$3,$4::jsonb)`, [f.workspaceId, job.id, claim, JSON.stringify(proof)]);
    const opts = { client, workspaceId: f.workspaceId, job, agent: { id: f.agentId }, auditWriter: async () => {} };
    assert.equal((await refresh(opts)).promoted, true);
    assert.equal(await refresh(opts), null);
    await client.query("UPDATE certificate_enrollments SET state='installed' WHERE id=$1", [enrollmentId]);
    await client.query("COMMIT");
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  const reality = require("../../apps/api/services/onboarding/certopsReality").loadAdcsReality;
  const scoped = { issueJobId: job.id, agentId: f.agentId, issuerId: f.issuerId };
  const installed = await reality(pool, f.workspaceId, scoped);
  assert.equal(installed.storeIssuance.installed, true);
  assert.equal(installed.storeIssuance.served, null);
  assert.equal((await reality(pool, randomUUID(), scoped)).storeIssuance, null);
  assert.equal((await reality(pool, f.workspaceId, { ...scoped, agentId: randomUUID() })).storeIssuance, null);
  assert.equal((await reality(pool, f.workspaceId, { ...scoped, issuerId: randomUUID() })).storeIssuance, null);
  let period = (await pool.query("SELECT * FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL", [f.workspaceId, certificateId])).rows[0];
  assert.ok(period.renewal_profile_id, "derived profile exists");
  assert.equal(period.automation_enabled, false);

  const issued = (await pool.query("SELECT * FROM managed_certificates WHERE id=$1", [certificateId])).rows[0];
  const discoveryCredential = randomUUID();
  const { createHash } = require("node:crypto");
  const { agent_id: publicAgentId } = (await pool.query(
    "UPDATE certops_agents SET credential_hash=$2 WHERE id=$1 RETURNING agent_id",
    [f.agentId, createHash("sha256").update(discoveryCredential).digest("hex")],
  )).rows[0];
  const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
  const agent = bindAuthenticatedCredential({ id: f.agentId, agentId: publicAgentId, workspaceId: f.workspaceId }, discoveryCredential);
  const { persistAgentDiscoveryEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
  const thumbprint = "a".repeat(40);
  const discover = async (sequence, storeName, keyPresent = true, targetHost = "agent-host.example.test") => {
    const result = await persistAgentDiscoveryEvidenceBatch({ dbPool: pool, agent, envelope: { sequence }, evidenceItems: [{
      evidenceId: randomUUID(), eventType: "certificate.observed", observedAt: new Date().toISOString(),
      fingerprintSha256: issued.fingerprint_sha256,
      metadata: [
        { name: "locationKind", value: "windows_store" },
        { name: "locationSlot", value: `LocalMachine/${storeName}/${thumbprint}` },
        { name: "targetHost", value: targetHost },
        { name: "storeLocation", value: "LocalMachine" },
        { name: "storeName", value: storeName },
        { name: "thumbprint", value: thumbprint },
        { name: "keyPresent", value: keyPresent },
        { name: "subject", value: "CN=app.example.com" },
        { name: "validTo", value: issued.not_after.toISOString() },
      ],
    }] });
    return result.items[0];
  };
  const observed = await discover(1, "My");
  assert.equal(observed.managedCertificateId, certificateId, "Store discovery must link to the proven issuance");
  const repeated = await discover(2, "My");
  assert.equal(repeated.managedCertificateId, certificateId);
  assert.equal(repeated.certificateInstanceId, observed.certificateInstanceId);
  const matching = await pool.query(`SELECT mc.id,p.id AS period_id,p.renewal_profile_id,p.automation_enabled
    FROM managed_certificates mc JOIN certops_management_periods p ON p.workspace_id=mc.workspace_id AND p.managed_certificate_id=mc.id
    WHERE mc.workspace_id=$1 AND mc.fingerprint_sha256=$2 AND p.ended_at IS NULL`, [f.workspaceId, issued.fingerprint_sha256]);
  assert.deepEqual(matching.rows, [{ id: certificateId, period_id: period.id, renewal_profile_id: period.renewal_profile_id, automation_enabled: false }]);
  const observationEvidence = await pool.query(`SELECT subject_id,metadata->>'managedCertificateId' AS certificate_id
    FROM certificate_evidence WHERE workspace_id=$1 AND evidence_type='certificate.observed'`, [f.workspaceId]);
  assert.deepEqual(observationEvidence.rows, Array(2).fill({ subject_id: certificateId, certificate_id: certificateId }));
  const otherStore = await discover(3, "WebHosting");
  assert.notEqual(otherStore.managedCertificateId, certificateId);
  // Model a duplicate discovered by an older control plane before the
  // issuance result was reconciled. Its period and evidence stay intact.
  const legacy = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,status,deployed_agent_id,key_mode)
    SELECT c.workspace_id,'agent_windows',target.source_ref,c.fingerprint_sha256,'Older Store observation',
      'discovered',c.deployed_agent_id,'os-store-managed'
    FROM managed_certificates c
    JOIN certificate_instances ci ON ci.managed_certificate_id=c.id
    JOIN certificate_targets target ON target.id=ci.target_id
    WHERE c.id=$1 AND ci.id=$2 RETURNING id`, [certificateId, observed.certificateInstanceId])).rows[0];
  assert.equal((await discover(4, "My")).managedCertificateId, legacy.id);
  const { listWindowsRenewal } = require("../../apps/api/services/certops/windowsIisConsent");
  const groups = () => listWindowsRenewal({ client: pool, workspaceId: f.workspaceId, identityId: period.current_identity_id });
  const duplicateGroups = (await groups()).groups.filter(group => group.agentId === f.agentId);
  assert.ok(duplicateGroups.every(group => group.ambiguous));
  assert.deepEqual(
    Object.fromEntries(duplicateGroups.map(group => [group.managedCertificateId, group.duplicateRole])),
    { [certificateId]: "issued", [legacy.id]: "observed" },
  );
  const legacyPeriod = duplicateGroups.find(group => group.managedCertificateId === legacy.id).periodId;
  const identity = require("../../apps/api/services/certops/certificateIdentity");
  await assert.rejects(identity.replaceManagingSource({ client: pool, workspaceId: f.workspaceId,
    periodId: legacyPeriod, managedCertificateId: legacy.id, renewalProfileId: period.renewal_profile_id,
    automationEnabled: true, actorUserId: f.actor }), error => error.code === "CERTOPS_WINDOWS_CONSENT_REFUSED");
  await identity.stopManagingSource({ client: pool, workspaceId: f.workspaceId, periodId: legacyPeriod, actorUserId: f.actor });
  const reattached = await discover(5, "My");
  assert.equal(reattached.managedCertificateId, certificateId);
  assert.equal(reattached.certificateInstanceId, observed.certificateInstanceId);
  assert.deepEqual((await groups()).groups.map(group => [group.managedCertificateId, group.ambiguous]), [[certificateId, false]]);
  assert.equal((await pool.query("SELECT ended_reason FROM certops_management_periods WHERE id=$1", [legacyPeriod])).rows[0].ended_reason, "stopped_by_operator");
  assert.equal(Number((await pool.query(`SELECT count(*) FROM certificate_evidence WHERE workspace_id=$1
    AND evidence_type='certificate.observed' AND subject_id=$2`, [f.workspaceId, legacy.id])).rows[0].count), 1);

  const afterDiscovery = (await pool.query("SELECT * FROM managed_certificates WHERE id=$1", [certificateId])).rows[0];
  assert.deepEqual(afterDiscovery, issued, "discovery must preserve the verified issuance and its key reference");
  const issuedStoreProfile = period.renewal_profile_id;
  await identity.stopManagingSource({ client: pool, workspaceId: f.workspaceId, periodId: period.id, actorUserId: f.actor });
  assert.deepEqual(await groups(), { groups: [], issuedStoreRegistrationIds: [certificateId] });
  assert.deepEqual(await listWindowsRenewal({ client: pool, workspaceId: randomUUID(), identityId: period.current_identity_id }),
    { groups: [], issuedStoreRegistrationIds: [] });
  const tracking = await identity.replaceManagingSource({ client: pool, workspaceId: f.workspaceId,
    managedCertificateId: certificateId, renewalProfileId: null, automationEnabled: false, actorUserId: f.actor });
  await assert.rejects(identity.replaceManagingSource({ client: pool, workspaceId: f.workspaceId, periodId: tracking.readded.periodId,
    managedCertificateId: certificateId, renewalProfileId: f.profile.id, automationEnabled: true, actorUserId: f.actor }),
  error => error.code === "CERTOPS_WINDOWS_CONSENT_REFUSED");
  period = (await pool.query("SELECT * FROM certops_management_periods WHERE id=$1", [tracking.readded.periodId])).rows[0];
  assert.equal(period.renewal_profile_id, null);
  const sweep = () => scheduler.runRenewalSchedulerSweep({ dbPool: pool, env: { CERTOPS_ENABLED: "true" }, auditWriter: async () => {} });
  const automaticJobs = async () => Number((await pool.query("SELECT COUNT(*) FROM certificate_jobs WHERE workspace_id=$1 AND subject_id=$2::text AND operation='renew' AND source='automation'", [f.workspaceId, certificateId])).rows[0].count);
  await sweep();
  assert.equal(await automaticJobs(), 0);
  await identity.replaceManagingSource({ client: pool, workspaceId: f.workspaceId, periodId: period.id,
    managedCertificateId: certificateId, renewalProfileId: issuedStoreProfile, automationEnabled: true, actorUserId: f.actor });
  period = (await pool.query("SELECT * FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL", [f.workspaceId, certificateId])).rows[0];
  assert.equal(period.automation_enabled, true);
  await sweep();
  assert.equal(await automaticJobs(), 1);
  await sweep();
  assert.equal(await automaticJobs(), 1);

  await pool.query(`INSERT INTO managed_certificates (workspace_id,status,source,source_ref,name,fingerprint_sha256,
      key_mode,key_reference,public_metadata,deployed_agent_id)
    SELECT workspace_id,status,source,$2,name,fingerprint_sha256,key_mode,key_reference,public_metadata,deployed_agent_id
    FROM managed_certificates WHERE id=$1`, [certificateId, randomUUID()]);
  const ambiguous = await discover(6, "My");
  assert.equal(ambiguous.unmanaged, true, "ambiguous issuance retains the observation without selecting an owner");
  assert.equal(ambiguous.managedCertificateId, null);
  const beforeNoKey = await pool.query("SELECT source FROM managed_certificates WHERE workspace_id=$1 AND fingerprint_sha256=$2 ORDER BY source",
    [f.workspaceId, issued.fingerprint_sha256]);
  assert.deepEqual(beforeNoKey.rows.map(row => row.source), ["agent_issuance", "agent_issuance", "agent_windows", "agent_windows"]);

  const noKey = await discover(7, "My", false, "no-key-slot.example.test");
  assert.notEqual(noKey.managedCertificateId, certificateId);
  assert.deepEqual((await pool.query(`SELECT mc.key_mode,p.renewal_profile_id,p.automation_enabled
    FROM managed_certificates mc JOIN certops_management_periods p ON p.managed_certificate_id=mc.id
    WHERE mc.id=$1`, [noKey.managedCertificateId])).rows, [{ key_mode: null, renewal_profile_id: null, automation_enabled: false }]);
});

test("orphaned first store issuance recovers only on its original agent", async () => {
  const f = await fixture();
  const secondAgent = (await pool.query(`INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,declared_target_selectors)
    VALUES($1,$2,'Other agent','0.18.0','1.0.0',$3,$4,'active',$5::jsonb) RETURNING id`,
    [f.workspaceId, "agent-" + randomUUID(), "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex"), JSON.stringify([TARGET.reference])])).rows[0].id;
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const client = await pool.connect();
  let created;
  try {
    await client.query("BEGIN");
    created = await require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob({ client,
      workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
      assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target, automationEnabled: false } });
    await client.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true WHERE id=$1", [created.job.id]);
    await client.query("COMMIT");
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  const options = { client: pool, workspaceId: f.workspaceId, enrollmentId: created.job.enrollmentId,
    orphanedJobId: created.job.id, acknowledgeUnknownEffect: true, reason: "Agent restarted after submission", actorUserId: f.actor,
    env: { CERTOPS_ENABLED: "true" }, audit: async () => {} };
  const recovery = await enrollments.recoverOrphanedEnrollment(options);
  assert.equal(recovery.created, true);
  const continuation = (await pool.query("SELECT assigned_agent_id,operation,enrollment_id FROM certificate_jobs WHERE id=$1", [recovery.jobId])).rows[0];
  assert.equal(continuation.assigned_agent_id, f.agentId);
  assert.notEqual(continuation.assigned_agent_id, secondAgent);
  assert.equal(continuation.operation, "continue-enrollment");
  assert.equal(continuation.enrollment_id, created.job.enrollmentId);
  const replay = await enrollments.recoverOrphanedEnrollment(options);
  assert.deepEqual(replay, { jobId: recovery.jobId, created: false });
});

test("AD CS issue approval binds its persisted enrollment, agent and snapshot", async () => {
  const f = await fixture();
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const client = await pool.connect();
  let job;
  try {
    await client.query("BEGIN");
    const result = await require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob({ client,
      workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
      assignedAgentId: f.agentId, requestedByUserId: f.actor, requiresApproval: true,
      payload: { issuerId: f.issuerId, target, automationEnabled: false } });
    job = result.job;
    await client.query("COMMIT");
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  const email = randomUUID() + "@example.test";
  const approver = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'Approver','x','local',true) RETURNING id", [email])).rows[0].id;
  const approvals = require("../../apps/api/services/certops/jobApprovals");
  const decision = await approvals.approveJob({ workspaceId: f.workspaceId, jobId: job.id, approverUserId: approver });
  assert.equal(decision.status, "pending");
  assert.equal((await approvals.requestApprovalState({ workspaceId: f.workspaceId, jobId: job.id })).approvalValid, true);
  const stored = (await pool.query("SELECT snapshot_bytes FROM certificate_enrollments WHERE id=$1", [job.enrollmentId])).rows[0];
  const snapshot = JSON.parse(Buffer.from(stored.snapshot_bytes).toString("utf8"));
  snapshot.template = "DifferentTemplate";
  const bytes = Buffer.from(JSON.stringify(snapshot));
  const digest = require("node:crypto").createHash("sha256").update(bytes).digest("hex");
  await pool.query("UPDATE certificate_enrollments SET snapshot_bytes=$2,snapshot_sha256=$3 WHERE id=$1", [job.enrollmentId, bytes, digest]);
  assert.equal((await approvals.requestApprovalState({ workspaceId: f.workspaceId, jobId: job.id })).approvalValid, false);
});

test("an approved store issue and its pending-CA continuation are claimable by the same qualified synthetic agent", async () => {
  const f = await fixture();
  const rawCredential = "synthetic-credential-" + randomUUID();
  const publicId = (await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1 RETURNING agent_id", [f.agentId,
    require("node:crypto").createHash("sha256").update(rawCredential).digest("hex")])).rows[0].agent_id;
  await pool.query(`UPDATE certops_agents SET platform='win32',declared_capabilities=$2::jsonb,capabilities_updated_at=NOW()
    WHERE id=$1`, [f.agentId, JSON.stringify(["windows-store-only-adcs-v1", "adcs-enroll-v1", "evidence-claim-binding-v1"])]);
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const client = await pool.connect();
  let job;
  try {
    await client.query("BEGIN");
    job = (await require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob({ client,
      workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
      assignedAgentId: f.agentId, requestedByUserId: f.actor, requiresApproval: true,
      payload: { issuerId: f.issuerId, target, automationEnabled: false } })).job;
    await client.query("COMMIT");
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  const email = randomUUID() + "@example.test";
  const approver = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'Approver','x','local',true) RETURNING id", [email])).rows[0].id;
  await require("../../apps/api/services/certops/jobApprovals").approveJob({ workspaceId: f.workspaceId, jobId: job.id, approverUserId: approver });
  const claim = () => require("../../apps/api/services/certops/agentDispatch").claimJobs({ dbPool: pool,
    agent: require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: f.agentId, agentId: publicId, workspaceId: f.workspaceId, status: "active", platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1" }, rawCredential),
    body: { maxJobs: 1, supportedActions: ["renew", "continue-enrollment"] }, env: { CERTOPS_ENABLED: "true" },
    deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job: signed }) => signed } });
  const firstClaim = await claim();
  assert.equal(firstClaim.jobs.length, 1);
  assert.equal(firstClaim.jobs[0].jobId, job.id);
  await pool.query("UPDATE certificate_jobs SET status='awaiting_issuer' WHERE id=$1", [job.id]);
  await pool.query(`UPDATE certificate_enrollments SET state='pending_issuance',request_id=123,pending_since=NOW(),next_poll_at=NOW()-interval '1 minute' WHERE id=$1`, [job.enrollmentId]);
  const scheduled = await enrollments.scheduleDueEnrollments({ client: pool });
  const next = scheduled.find(item => item.enrollmentId === job.enrollmentId);
  assert.ok(next, "the pending CA enrollment schedules its continuation");
  const continued = await claim();
  assert.equal(continued.jobs.length, 1);
  assert.equal(continued.jobs[0].jobId, next.jobId);
  assert.equal((await pool.query("SELECT assigned_agent_id,status FROM certificate_jobs WHERE id=$1", [next.jobId])).rows[0].assigned_agent_id, f.agentId);
  // If the agent disappears after the CA issues the leaf, recovery stays on
  // the original enrollment and does not demand a new human approval.
  await pool.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true WHERE id=$1", [next.jobId]);
  await pool.query("UPDATE certificate_enrollments SET state='issued' WHERE id=$1", [job.enrollmentId]);
  const recovery = await enrollments.recoverOrphanedEnrollment({ client: pool, workspaceId: f.workspaceId,
    enrollmentId: job.enrollmentId, orphanedJobId: next.jobId, acknowledgeUnknownEffect: true,
    reason: "Resume issued enrollment", actorUserId: f.actor, env: { CERTOPS_ENABLED: "true" }, audit: async () => {} });
  assert.equal(recovery.created, true);
  const recovered = await claim();
  assert.equal(recovered.jobs.length, 1);
  assert.equal(recovered.jobs[0].jobId, recovery.jobId);
  assert.equal((await pool.query("SELECT assigned_agent_id FROM certificate_jobs WHERE id=$1", [recovery.jobId])).rows[0].assigned_agent_id, f.agentId);
});

test("store issuance requires fresh qualified capability but replay survives capability expiry", async () => {
  const f = await fixture();
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const idempotencyKey = randomUUID();
  const issue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const options = { workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey,
    assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target, automationEnabled: false } };
  const attempt = async () => {
    const client = await pool.connect();
    try { await client.query("BEGIN"); const result = await issue({ ...options, client }); await client.query("COMMIT"); return result; }
    catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  };
  const caps = ["windows-store-only-adcs-v1", "adcs-enroll-v1", "evidence-claim-binding-v1"];
  for (const incomplete of [[], ...caps.map(missing => caps.filter(capability => capability !== missing))]) {
    await pool.query("UPDATE certops_agents SET declared_capabilities=$2::jsonb,capabilities_updated_at=NOW() WHERE id=$1", [f.agentId, JSON.stringify(incomplete)]);
    await assert.rejects(attempt, /fresh Windows store/);
    assert.equal(Number((await pool.query("SELECT count(*) FROM managed_certificates WHERE workspace_id=$1 AND source_ref=$2", [f.workspaceId, idempotencyKey])).rows[0].count), 0);
  }
  await pool.query("UPDATE certops_agents SET declared_capabilities=$2::jsonb,capabilities_updated_at=NOW()-interval '2 days' WHERE id=$1", [f.agentId, JSON.stringify(caps)]);
  await assert.rejects(attempt, /fresh Windows store/);
  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW() WHERE id=$1", [f.agentId]);
  const first = await attempt();
  assert.equal(first.created, true);
  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW()-interval '2 days' WHERE id=$1", [f.agentId]);
  const replay = await attempt();
  assert.equal(replay.created, false);
  assert.equal(replay.job.id, first.job.id);
});

test("server AD CS policy is bounded, frozen and bound to idempotent replay", async () => {
  const f = await fixture();
  const issue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const options = { workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
    assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target },
    adcsEnrollmentPolicy: { pollInterval: 1200, pendingTimeout: 7200 } };
  const run = async (changes = {}) => { const client = await pool.connect(); try { await client.query("BEGIN"); const result = await issue({ ...options, ...changes, client }); await client.query("COMMIT"); return result; } catch (e) { await client.query("ROLLBACK"); throw e; } finally { client.release(); } };
  await assert.rejects(run({ adcsEnrollmentPolicy: { pollInterval: 1 } }), /policy bounds/);
  await assert.rejects(run({ payload: { ...options.payload, pollInterval: 1200 } }), /requires an issuer/);
  const created = await run();
  const snapshot = JSON.parse((await pool.query("SELECT snapshot_bytes FROM certificate_enrollments WHERE id=$1", [created.job.enrollmentId])).rows[0].snapshot_bytes.toString("utf8"));
  assert.equal(snapshot.pollInterval, 1200);
  assert.equal(snapshot.pendingTimeout, 7200);
  assert.equal((await run()).created, false);
  await assert.rejects(run({ adcsEnrollmentPolicy: { pollInterval: 1201, pendingTimeout: 7200 } }), error => error.code === "CERTOPS_JOB_IDEMPOTENCY_CONFLICT");
});

test("retirement or credential rotation wins against already authenticated agent operations", async () => {
  const dispatch = require("../../apps/api/services/certops/agentDispatch");
  const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
  const crypto = require("node:crypto");
  for (const mutation of ["retire", "rotate"]) {
    const f = await fixture();
    const raw = "synthetic-authenticated-credential-" + randomUUID();
    const agentPublicId = (await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1 RETURNING agent_id", [f.agentId, crypto.createHash("sha256").update(raw).digest("hex")])).rows[0].agent_id;
    const agent = bindAuthenticatedCredential({ id: f.agentId, workspaceId: f.workspaceId, agentId: agentPublicId, status: "active", protocolVersion: "1.0.0", agentVersion: "0.18.1" }, raw);
    const writer = await pool.connect();
    try {
      await writer.query("BEGIN");
      if (mutation === "retire") await writer.query("UPDATE certops_agents SET status='retired',retired_at=NOW() WHERE id=$1", [f.agentId]);
      else await writer.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1", [f.agentId, crypto.createHash("sha256").update("rotated-" + randomUUID()).digest("hex")]);
      const deps = { enforceAgentSequence: async () => {}, consumeNonce: async () => ({ consumed: true }) };
      const calls = [
        dispatch.recordHeartbeat({ dbPool: pool, agent, envelope: {}, body: {}, deps }),
        dispatch.claimJobs({ dbPool: pool, agent, body: { supportedActions: [] }, deps }),
        dispatch.renewJobLease({ dbPool: pool, agent, jobId: randomUUID(), claimId: randomUUID(), deps }),
        dispatch.ingestResult({ dbPool: pool, agent, body: { jobId: randomUUID(), claimId: randomUUID(), status: "failed" }, deps }),
        require("../../apps/api/services/certops/agentJobLogs").ingestAgentJobLogs({ dbPool: pool, agent, jobId: randomUUID(), body: { claimId: randomUUID() } }),
      ];
      const settled = Promise.allSettled(calls);
      assert.equal(await Promise.race([settled.then(() => "settled"), new Promise(resolve => setTimeout(() => resolve("waiting"), 100))]), "waiting");
      await writer.query("COMMIT");
      const results = await settled;
      const expected = mutation === "retire" ? "CERTOPS_AGENT_RETIRED" : "CERTOPS_AGENT_CREDENTIAL_STALE";
      assert.ok(results.every(result => result.status === "rejected" && result.reason.code === expected), JSON.stringify(results));
    } catch (error) { await writer.query("ROLLBACK"); throw error; } finally { writer.release(); }
  }
});

test("terminal enrollment wins a concurrent proof recovery preparation", async () => {
  const f = await fixture();
  const issue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const recovery = require("../../apps/api/services/certops/adcsProofRecovery");
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const creator = await pool.connect();
  let job;
  try {
    await creator.query("BEGIN");
    job = (await issue({ client: creator, workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
      assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target } })).job;
    await creator.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true,claim_id=$2,attempt_count=1 WHERE id=$1", [job.id, randomUUID()]);
    await creator.query("COMMIT");
  } catch (error) { await creator.query("ROLLBACK"); throw error; } finally { creator.release(); }
  const writer = await pool.connect(), reader = await pool.connect();
  try {
    await writer.query("BEGIN"); await reader.query("BEGIN");
    await writer.query("UPDATE certificate_enrollments SET state='cancelled' WHERE id=$1", [job.enrollmentId]);
    const result = recovery.prepareAdcsProofRecoveryTx({ client: reader, workspaceId: f.workspaceId, enrollmentId: job.enrollmentId,
      originalJobId: job.id, actorUserId: f.actor, reason: "Inspect uncertain installation", audit: async () => {} });
    const settled = result.then(() => "accepted", () => "rejected");
    assert.equal(await Promise.race([settled, new Promise(resolve => setTimeout(() => resolve("waiting"), 150))]), "waiting");
    await writer.query("COMMIT");
    await assert.rejects(result, { code: "CERTOPS_ADCS_PROOF_INVALID" });
    await reader.query("ROLLBACK");
    const counts = (await pool.query("SELECT count(*)::int AS n FROM certops_adcs_proof_recovery_intents WHERE enrollment_id=$1", [job.enrollmentId])).rows[0];
    assert.equal(counts.n, 0);
  } finally { await writer.query("ROLLBACK").catch(() => {}); await reader.query("ROLLBACK").catch(() => {}); writer.release(); reader.release(); }
});

test("expected identity committed after claim expiry cannot authorize proof recovery after lease renewal", async () => {
  const f = await fixture();
  const crypto = require("node:crypto");
  const raw = "expected-expiry-" + randomUUID();
  const publicId = (await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1 RETURNING agent_id", [f.agentId, crypto.createHash("sha256").update(raw).digest("hex")])).rows[0].agent_id;
  const agent = require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: f.agentId, workspaceId: f.workspaceId, agentId: publicId }, raw);
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const recovery = require("../../apps/api/services/certops/adcsProofRecovery");
  const issue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const client = await pool.connect();
  let job, receipt;
  try {
    await client.query("BEGIN");
    job = (await issue({ client, workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(), assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target } })).job;
    const claim = randomUUID();
    await client.query("UPDATE certificate_jobs SET status='running',claimed_by_agent_id=$2,claim_id=$3,attempt_count=1,lease_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1", [job.id, f.agentId, claim]);
    const metadata = { step: "adcs.expected-identity", enrollmentId: job.enrollmentId, destinationSha256: crypto.createHash("sha256").update(JSON.stringify(target)).digest("hex"), fingerprintSha256: "ab".repeat(32), csrSpkiSha256: "cd".repeat(32), leafSpkiSha256: "cd".repeat(32) };
    const evidence = (await client.query("INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,attempt_count,created_by_agent_id,metadata) VALUES($1,$2,'validation.passed',$3,1,$4,$5::jsonb) RETURNING id", [f.workspaceId, job.id, claim, f.agentId, JSON.stringify(metadata)])).rows[0].id;
    receipt = await recovery.recordAdcsExpectedIdentityTx({ client, agent, jobId: job.id, evidenceId: evidence });
    await client.query("SELECT pg_sleep(4)");
    await client.query("COMMIT");
    await require("../../apps/api/services/certops/agentDispatch").renewJobLease({ dbPool: pool, agent,
      envelope: {}, jobId: job.id, claimId: claim,
      deps: { enforceAgentSequence: async () => {}, extendJobNonceExpiry: async () => ({ expiresAt: new Date(Date.now()+60000).toISOString() }) } });
    await client.query("BEGIN");
    await assert.rejects(recovery.witnessCommittedAdcsIdentityTx({ client, agent, jobId: job.id, receiptId: receipt.receiptId }), /not observed within the original claim/);
    await client.query("ROLLBACK");
  } finally { await client.query("ROLLBACK").catch(() => {}); client.release(); }
  await pool.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true WHERE id=$1", [job.id]);
  const tx = await pool.connect();
  try {
    await tx.query("BEGIN");
    const result = await recovery.prepareAdcsProofRecoveryTx({ client: tx, workspaceId: f.workspaceId, enrollmentId: job.enrollmentId, originalJobId: job.id, actorUserId: f.actor, reason: "Inspect", audit: async () => {} });
    assert.equal(result.state, "expected_identity_unavailable");
    await tx.query("COMMIT");
  } finally { tx.release(); }
});

test("AD CS receipt deadline upgrade preserves identities and refuses an unproven or late witness", async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(`CREATE TEMP TABLE certops_adcs_expected_identity_receipts(
      id uuid, fingerprint_sha256 text, origin_xid bigint, committed_seen_at timestamptz) ON COMMIT DROP`);
    const id = randomUUID();
    await client.query(`INSERT INTO certops_adcs_expected_identity_receipts
      VALUES($1,$2,txid_current()-1,clock_timestamp())`, [id, "ab".repeat(32)]);
    const sql = require("node:fs").readFileSync(require("node:path").join(__dirname,
      "../../apps/api/migrations/126-certops-adcs-receipt-deadline.sql"), "utf8");
    await client.query(sql);
    await client.query(sql); // An interrupted migration can be retried safely.
    const receipt = (await client.query("SELECT * FROM certops_adcs_expected_identity_receipts")).rows[0];
    assert.equal(receipt.id, id);
    assert.equal(receipt.fingerprint_sha256, "ab".repeat(32));
    assert.equal(receipt.committed_seen_at, null);
    assert.equal(receipt.receipt_claim_expires_at, null);
    for (const change of [
      "committed_seen_at=clock_timestamp()",
      "receipt_claim_expires_at='2026-11-16T12:00:00Z',committed_seen_at='2026-11-16T12:00:00Z'",
      "receipt_claim_expires_at='2026-11-16T12:00:00Z',committed_seen_at='2026-11-16T12:00:00.000001Z'",
      "origin_xid=NULL,receipt_claim_expires_at='2026-11-16T12:00:00Z',committed_seen_at='2026-11-16T11:59:59Z'",
    ]) {
      await client.query("SAVEPOINT invalid_witness");
      await assert.rejects(client.query(`UPDATE certops_adcs_expected_identity_receipts SET ${change}`), { code: "23514" });
      await client.query("ROLLBACK TO SAVEPOINT invalid_witness");
    }
    await client.query(`UPDATE certops_adcs_expected_identity_receipts
      SET receipt_claim_expires_at='2026-11-16T12:00:00Z',committed_seen_at='2026-11-16T11:59:59.999999Z'`);
  } finally { await client.query("ROLLBACK"); client.release(); }
});

for (const [hasIisConsumers, fromContinuation] of [[false, false], [true, false], [false, true]]) test(
  `AD CS proof recovery verifies a reaped ${fromContinuation ? "continuation " : ""}claim with ${hasIisConsumers ? "pending IIS" : "no IIS"}`, async t => {
  const f = await fixture();
  const crypto = require("node:crypto");
  const rawCredential = "expected-identity-" + randomUUID();
  const publicId = (await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1 RETURNING agent_id", [f.agentId, crypto.createHash("sha256").update(rawCredential).digest("hex")])).rows[0].agent_id;
  const agent = require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: f.agentId, workspaceId: f.workspaceId, agentId: publicId }, rawCredential);
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const issue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const recovery = require("../../apps/api/services/certops/adcsProofRecovery");
  const client = await pool.connect();
  let job, issuanceJob, evidenceId;
  const originalClaimId = randomUUID();
  try {
    await client.query("BEGIN");
    issuanceJob = (await issue({ client, workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
      assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target } })).job;
    job = issuanceJob;
    if (fromContinuation) {
      await client.query("UPDATE certificate_jobs SET status='awaiting_issuer' WHERE id=$1", [issuanceJob.id]);
      await client.query(`UPDATE certificate_enrollments SET state='pending_issuance',request_id=123,
        pending_since=NOW(),next_poll_at=NOW()-interval '1 minute' WHERE id=$1`, [issuanceJob.enrollmentId]);
      await client.query("COMMIT");
      const continued = (await enrollments.scheduleDueEnrollments({ client: pool })).find(item => item.enrollmentId === issuanceJob.enrollmentId);
      assert.ok(continued);
      job = { ...issuanceJob, id: continued.jobId };
      await client.query("BEGIN");
    }
    await client.query(`UPDATE certificate_jobs SET status='running',claimed_by_agent_id=$2,claim_id=$3,attempt_count=1,
      lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1`, [job.id, f.agentId, originalClaimId]);
    if (hasIisConsumers) {
      const row = (await client.query("SELECT snapshot_bytes FROM certificate_enrollments WHERE id=$1", [job.enrollmentId])).rows[0];
      const snapshot = JSON.parse(row.snapshot_bytes.toString("utf8"));
      snapshot.iisConsumers = [{ consumerId: randomUUID(), authorizationRevision: 1 }];
      const bytes = Buffer.from(JSON.stringify(snapshot));
      await client.query("UPDATE certificate_enrollments SET snapshot_bytes=$2,snapshot_sha256=$3 WHERE id=$1",
        [job.enrollmentId, bytes, crypto.createHash("sha256").update(bytes).digest("hex")]);
    }
    const metadata = { step: "adcs.expected-identity", enrollmentId: job.enrollmentId,
      destinationSha256: crypto.createHash("sha256").update(JSON.stringify(target)).digest("hex"),
      fingerprintSha256: "ab".repeat(32), csrSpkiSha256: "cd".repeat(32), leafSpkiSha256: "cd".repeat(32) };
    evidenceId = (await client.query(`INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,attempt_count,created_by_agent_id,metadata)
      VALUES($1,$2,'validation.passed',$3,1,$4,$5::jsonb) RETURNING id`, [f.workspaceId, job.id, originalClaimId, f.agentId, JSON.stringify(metadata)])).rows[0].id;
    // A terminal transition must not discard a valid fact from the still-live
    // original claim, even though proof-only recovery will be unavailable.
    await client.query("SAVEPOINT terminal_receipt");
    await client.query("UPDATE certificate_enrollments SET state='cancelled' WHERE id=$1", [job.enrollmentId]);
    assert.equal((await recovery.recordAdcsExpectedIdentityTx({ client, agent, jobId: job.id, evidenceId })).created, true);
    await client.query("ROLLBACK TO SAVEPOINT terminal_receipt");
    await client.query("UPDATE certificate_jobs SET lease_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1", [job.id]);
    const first = await recovery.recordAdcsExpectedIdentityTx({ client, agent, jobId: job.id, evidenceId });
    assert.equal(first.created, true);
    assert.deepEqual(await recovery.recordAdcsExpectedIdentityTx({ client, agent, jobId: job.id, evidenceId }), { receiptId: first.receiptId, created: false });
    await assert.rejects(recovery.witnessCommittedAdcsIdentityTx({ client, agent, jobId: job.id, receiptId: first.receiptId }), /not observed within the original claim/);
    await client.query("COMMIT");
    await client.query("BEGIN");
    for (const mutation of ["claim", "attempt", "credential", "legacy"]) {
      await client.query("SAVEPOINT invalid_commit_witness");
      if (mutation === "claim") await client.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [job.id, randomUUID()]);
      if (mutation === "attempt") await client.query("UPDATE certificate_jobs SET attempt_count=attempt_count+1 WHERE id=$1", [job.id]);
      if (mutation === "legacy") await client.query("UPDATE certops_adcs_expected_identity_receipts SET receipt_claim_expires_at=NULL WHERE id=$1", [first.receiptId]);
      if (mutation === "credential") await client.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1", [f.agentId, "ef".repeat(32)]);
      await assert.rejects(recovery.witnessCommittedAdcsIdentityTx({ client, agent, jobId: job.id, receiptId: first.receiptId }),
        mutation === "credential" ? { code: "CERTOPS_AGENT_CREDENTIAL_STALE" } : /not observed within the original claim/);
      await client.query("ROLLBACK TO SAVEPOINT invalid_commit_witness");
    }
    await recovery.witnessCommittedAdcsIdentityTx({ client, agent, jobId: job.id, receiptId: first.receiptId });
    const witnessBefore = (await client.query("SELECT committed_seen_at,receipt_claim_expires_at FROM certops_adcs_expected_identity_receipts WHERE id=$1", [first.receiptId])).rows[0];
    await client.query(`SELECT pg_sleep(GREATEST(0,extract(epoch FROM (receipt_claim_expires_at-clock_timestamp())))+0.05)
      FROM certops_adcs_expected_identity_receipts WHERE id=$1`, [first.receiptId]);
    await client.query("COMMIT");
    // A lost ACK can be replayed after renewal only because the original
    // committed witness already proves receipt admission before its deadline.
    await require("../../apps/api/services/certops/agentDispatch").renewJobLease({ dbPool: pool, agent,
      jobId: job.id, claimId: originalClaimId, deps: { enforceAgentSequence: async () => {},
        extendJobNonceExpiry: async () => ({ expiresAt: new Date(Date.now()+60000).toISOString() }) } });
    await client.query("BEGIN");
    await recovery.witnessCommittedAdcsIdentityTx({ client, agent, jobId: job.id, receiptId: first.receiptId });
    await client.query("COMMIT");
    assert.deepEqual((await client.query("SELECT committed_seen_at,receipt_claim_expires_at FROM certops_adcs_expected_identity_receipts WHERE id=$1", [first.receiptId])).rows[0], witnessBefore);
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  await pool.query("UPDATE certificate_jobs SET lease_expires_at=NOW()-interval '2 hours' WHERE id=$1", [job.id]);
  const { reapExpiredLeases } = await import("../../apps/worker/src/certops-worker.js");
  const reaperClient = await pool.connect();
  try {
    assert.deepEqual(await reapExpiredLeases({ client: reaperClient, batchSize: 1 }), { scanned: 1, requeued: 0, failed: 1, deferred: 0 });
  } finally { reaperClient.release(); }
  const orphan = (await pool.query("SELECT status,claim_id,claimed_by_agent_id FROM certificate_jobs WHERE id=$1", [job.id])).rows[0];
  assert.deepEqual(orphan, { status: "orphaned_unknown_effect", claim_id: null, claimed_by_agent_id: null });
  const afterExpiry = await pool.connect();
  try {
    await afterExpiry.query("BEGIN");
    await assert.rejects(recovery.recordAdcsExpectedIdentityTx({ client: afterExpiry, agent, jobId: job.id, evidenceId }), /claim is no longer admissible/);
    await afterExpiry.query("ROLLBACK");
  } finally { afterExpiry.release(); }
  const resultTx = await pool.connect();
  let proofJobId;
  try {
    await resultTx.query("BEGIN");
    const request = { client: resultTx, workspaceId: f.workspaceId, enrollmentId: job.enrollmentId, originalJobId: job.id,
      actorUserId: f.actor, reason: "Inspect the installed certificate", audit: async () => {} };
    const before = Number((await resultTx.query("SELECT count(*) FROM certificate_jobs WHERE workspace_id=$1", [f.workspaceId])).rows[0].count);
    for (const terminal of ["cancelled", "expired", "abandoned"]) {
      await resultTx.query("SAVEPOINT terminal_before_prepare");
      await resultTx.query("UPDATE certificate_enrollments SET state=$2 WHERE id=$1", [job.enrollmentId, terminal]);
      await assert.rejects(recovery.prepareAdcsProofRecoveryTx(request), { code: "CERTOPS_ADCS_PROOF_INVALID" });
      await resultTx.query("ROLLBACK TO SAVEPOINT terminal_before_prepare");
    }
    await resultTx.query("SAVEPOINT incorrect_reaper_attempt");
    await resultTx.query(`UPDATE certificate_job_log SET metadata=jsonb_set(metadata,'{attemptCount}','2')
      WHERE workspace_id=$1 AND job_id=$2 AND metadata->>'sweep'='lease-reaper'`, [f.workspaceId, job.id]);
    assert.deepEqual(await recovery.prepareAdcsProofRecoveryTx(request), { state: "expected_identity_unavailable", created: false });
    await resultTx.query("ROLLBACK TO SAVEPOINT incorrect_reaper_attempt");
    const intent = await recovery.prepareAdcsProofRecoveryTx(request);
    assert.equal(intent.state, "transport_unavailable");
    assert.equal(intent.created, true);
    assert.equal((await recovery.prepareAdcsProofRecoveryTx(request)).created, false);
    await resultTx.query("SAVEPOINT missing_commit_witness");
    await resultTx.query("UPDATE certops_adcs_expected_identity_receipts SET committed_seen_at=NULL WHERE workspace_id=$1", [f.workspaceId]);
    await assert.rejects(recovery.queueAdcsProofRecoveryTx({ client: resultTx, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor }), { code: "CERTOPS_ADCS_PROOF_INVALID" });
    await assert.rejects(require("../../apps/api/services/certops/jobs").createCertificateJob({
      client: resultTx, transactionOwned: true, workspaceId: f.workspaceId,
      operation: "adcs-installation-proof", allowAdcsProofOnly: true, adcsProofIntentId: intent.intentId,
      enrollmentId: job.enrollmentId, assignedAgentId: f.agentId, subjectType: "managed_certificate",
      subjectId: String(job.subjectId), source: "api", mode: "real", requestedByUserId: f.actor,
      idempotencyKey: randomUUID(), returnOutcome: true,
      payload: { schemaVersion: 1, certificateId: String(job.subjectId), target, keyMode: "os-store-managed" },
    }), { code: "CERTOPS_JOB_INVALID" });
    await resultTx.query("ROLLBACK TO SAVEPOINT missing_commit_witness");
    assert.equal(Number((await resultTx.query("SELECT count(*) FROM certificate_jobs WHERE workspace_id=$1", [f.workspaceId])).rows[0].count), before);
    await resultTx.query(`UPDATE certops_agents SET declared_capabilities=$2::jsonb,capabilities_updated_at=NOW() WHERE id=$1`,
      [f.agentId, JSON.stringify(["windows-store-only-adcs-v1", "adcs-enroll-v1", "evidence-claim-binding-v1", "adcs-store-proof-only-v1"])]);
    for (const terminal of ["cancelled", "expired", "abandoned"]) {
      await resultTx.query("SAVEPOINT terminal_before_queue");
      await resultTx.query("UPDATE certificate_enrollments SET state=$2 WHERE id=$1", [job.enrollmentId, terminal]);
      await assert.rejects(recovery.queueAdcsProofRecoveryTx({ client: resultTx, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor }), { code: "CERTOPS_ADCS_PROOF_INVALID" });
      await resultTx.query("ROLLBACK TO SAVEPOINT terminal_before_queue");
    }
    const queued = await recovery.queueAdcsProofRecoveryTx({ client: resultTx, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor });
    assert.equal(queued.created, true);
    assert.equal(queued.job.operation, "adcs-installation-proof");
    proofJobId = queued.job.id;
    assert.equal((await recovery.queueAdcsProofRecoveryTx({ client: resultTx, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor })).created, false);
    await resultTx.query("SAVEPOINT missing_replay_witness");
    await resultTx.query("UPDATE certops_adcs_expected_identity_receipts SET committed_seen_at=NULL WHERE workspace_id=$1", [f.workspaceId]);
    await assert.rejects(recovery.queueAdcsProofRecoveryTx({ client: resultTx, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor }), { code: "CERTOPS_ADCS_PROOF_INVALID" });
    assert.equal(await recovery.loadAdcsProofJobBindingTx({ client: resultTx, workspaceId: f.workspaceId, jobId: proofJobId, agentId: f.agentId }), null);
    await resultTx.query("ROLLBACK TO SAVEPOINT missing_replay_witness");
    for (const terminal of ["cancelled", "expired", "abandoned"]) {
      await resultTx.query("SAVEPOINT terminal_after_queue");
      await resultTx.query("UPDATE certificate_enrollments SET state=$2 WHERE id=$1", [job.enrollmentId, terminal]);
      await assert.rejects(recovery.queueAdcsProofRecoveryTx({ client: resultTx, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor }), { code: "CERTOPS_ADCS_PROOF_INVALID" });
      assert.equal(await recovery.loadAdcsProofJobBindingTx({ client: resultTx, workspaceId: f.workspaceId, jobId: queued.job.id, agentId: f.agentId }), null);
      await resultTx.query("ROLLBACK TO SAVEPOINT terminal_after_queue");
    }
    const binding = await recovery.loadAdcsProofJobBindingTx({ client: resultTx, workspaceId: f.workspaceId, jobId: queued.job.id, agentId: f.agentId });
    assert.equal(binding.originalJobId, job.id);
    assert.equal(binding.originalClaimId, originalClaimId);
    assert.equal(binding.fingerprintSha256, "ab".repeat(32));
    assert.equal(await recovery.loadAdcsProofJobBindingTx({ client: resultTx, workspaceId: f.workspaceId, jobId: queued.job.id, agentId: randomUUID() }), null);
    const terminalWriter = await pool.connect();
    try {
      await terminalWriter.query("BEGIN");
      await terminalWriter.query("SET LOCAL statement_timeout = '5s'");
      const transition = terminalWriter.query("UPDATE certificate_enrollments SET state='cancelled' WHERE id=$1", [job.enrollmentId]);
      const settled = transition.then(() => "updated", () => "rejected");
      assert.equal(await Promise.race([settled, new Promise(resolve => setTimeout(() => resolve("waiting"), 150))]), "waiting");
      await resultTx.query("COMMIT");
      await transition;
      await terminalWriter.query("ROLLBACK");
    } finally { await terminalWriter.query("ROLLBACK").catch(() => {}); terminalWriter.release(); }
  } catch (error) { await resultTx.query("ROLLBACK"); throw error; } finally { resultTx.release(); }
  const claimedProof = await require("../../apps/api/services/certops/agentDispatch").claimJobs({ dbPool: pool,
    agent: require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: f.agentId, agentId: publicId, workspaceId: f.workspaceId, status: "active", platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1" }, rawCredential),
    body: { maxJobs: 1, supportedActions: ["adcs-installation-proof"] }, env: { CERTOPS_ENABLED: "true" },
    deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job: signed }) => signed } });
  assert.equal(claimedProof.jobs.length, 1);
  assert.equal(claimedProof.jobs[0].jobId, proofJobId);
  assert.equal(claimedProof.jobs[0].adcsProof.originalJobId, job.id);
  assert.equal(claimedProof.jobs[0].caEndpoint, undefined);
  const failedProof = (await pool.query("SELECT claim_id FROM certificate_jobs WHERE id=$1", [proofJobId])).rows[0];
  await require("../../apps/api/services/certops/agentDispatch").ingestResult({ dbPool: pool, agent,
    body: { jobId: proofJobId, claimId: failedProof.claim_id, status: "failed", nonce: randomUUID(), errorMessage: "Enrollment lock unavailable" },
    deps: { consumeNonce: async () => ({ consumed: true }), enforceAgentSequence: async () => {}, enqueueOutboxEvent: async () => {} } });
  const retryClient = await pool.connect();
  try {
    await retryClient.query("BEGIN");
    const intent = await recovery.prepareAdcsProofRecoveryTx({ client: retryClient, workspaceId: f.workspaceId, enrollmentId: job.enrollmentId,
      originalJobId: job.id, actorUserId: f.actor, reason: "Retry read-only inspection" });
    const queue = () => recovery.queueAdcsProofRecoveryTx({ client: retryClient, workspaceId: f.workspaceId, intentId: intent.intentId, actorUserId: f.actor });
    const retry = await queue();
    assert.equal(retry.state, "queued");
    assert.equal(retry.created, true);
    assert.notEqual(retry.job.id, proofJobId);
    assert.equal((await retryClient.query("SELECT status FROM certificate_jobs WHERE id=$1", [proofJobId])).rows[0].status, "failed");
    const activeReplay = await queue();
    assert.equal(activeReplay.created, false);
    assert.equal(activeReplay.job.id, retry.job.id);
    proofJobId = retry.job.id;
    await retryClient.query("COMMIT");
  } catch (error) { await retryClient.query("ROLLBACK"); throw error; } finally { retryClient.release(); }
  const claimedRetry = await require("../../apps/api/services/certops/agentDispatch").claimJobs({ dbPool: pool,
    agent: require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: f.agentId, agentId: publicId, workspaceId: f.workspaceId, status: "active", platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1" }, rawCredential),
    body: { maxJobs: 1, supportedActions: ["adcs-installation-proof"] }, env: { CERTOPS_ENABLED: "true" },
    deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job: signed }) => signed } });
  assert.equal(claimedRetry.jobs[0].jobId, proofJobId);
  const proofJob = (await pool.query("SELECT * FROM certificate_jobs WHERE id=$1", [proofJobId])).rows[0];
  const signedProof = claimedRetry.jobs[0].adcsProof;
  const metadata = { ...signedProof, ownerAgentId: signedProof.agentId, step: "adcs-proof-only", store: "LocalMachine\\My",
    destinationType: "windows-cert-store", keyPossessionVerified: true, machineKey: true, nonExportable: true,
    validTo: "2027-11-10T00:00:00.000Z" };
  delete metadata.agentId;
  const proofEvidence = (await pool.query(`INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,attempt_count,created_by_agent_id,metadata)
    VALUES($1,$2,'validation.passed',$3,$4,$5,$6::jsonb) RETURNING id`, [f.workspaceId, proofJobId, proofJob.claim_id, proofJob.attempt_count, f.agentId, JSON.stringify({ ...metadata, fingerprintSha256: "00".repeat(32) })])).rows[0].id;
  const { ingestResult } = require("../../apps/api/services/certops/agentDispatch");
  const auditEvents = [];
  const nonce = randomBytes(24).toString("hex");
  const firstPass = randomBytes(16).toString("hex");
  const replayPass = randomBytes(16).toString("hex");
  await pool.query(`INSERT INTO certops_consumed_nonces(nonce,job_id,workspace_id,issued_to_agent_id,expires_at)
    VALUES($1,$2,$3,$4,now()+interval '5 minutes')`, [nonce, proofJobId, f.workspaceId, f.agentId]);
  const submit = (outboxPassId, report = ingestResult) => report({ dbPool: pool, agent, outboxPassId,
    body: { jobId: proofJobId, claimId: proofJob.claim_id, status: "succeeded", nonce },
    deps: { enforceAgentSequence: async () => {}, writeAudit: async event => { auditEvents.push(event.action); }, enqueueOutboxEvent: async () => {} } });
  // An expired claim must not accept either evidence or result, even before
  // the orphan reaper has transitioned the job.
  await pool.query("UPDATE certificate_jobs SET lease_expires_at=NOW()-interval '1 second' WHERE id=$1", [proofJobId]);
  await assert.rejects(require("../../apps/api/services/certops/agentDispatch").assertEvidenceClaimOwnership({ dbPool: pool, agent, jobId: proofJobId, claimId: proofJob.claim_id }), { code: "CERTOPS_AGENT_LEASE_INVALID" });
  await assert.rejects(submit(), { code: "CERTOPS_AGENT_LEASE_INVALID" });
  assert.equal((await pool.query("SELECT status FROM managed_certificates WHERE id=$1", [job.subjectId])).rows[0].status, "provisioning");
  await pool.query("UPDATE certificate_jobs SET lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1", [proofJobId]);
  await assert.rejects(require("../../apps/api/services/certops/agentDispatch").assertEvidenceClaimOwnership({ dbPool: pool, agent, jobId: proofJobId }), { code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH" });
  await assert.rejects(submit(), /matching claim-bound installation evidence/);
  assert.equal((await pool.query("SELECT status FROM managed_certificates WHERE id=$1", [job.subjectId])).rows[0].status, "provisioning");
  await pool.query("DELETE FROM certificate_evidence WHERE id=$1", [proofEvidence]);
  const { persistAgentJobEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
  const item = { evidenceId: "proof-only-first-inspection", eventType: "validation.passed", observedAt: new Date().toISOString(),
    fingerprintSha256: metadata.fingerprintSha256, metadata: Object.entries(metadata).map(([name, value]) => ({ name, value })) };
  const reportEvidence = (outboxPassId, evidenceItem = item) => persistAgentJobEvidenceBatch({ dbPool: pool, agent,
    jobId: proofJobId, claimId: proofJob.claim_id, evidenceItems: [evidenceItem], outboxPassId,
    deps: { enforceAgentSequence: async () => {} } });
  const { Pool } = require("pg");
  const readOnlyPool = new Pool({ host: process.env.DB_HOST, port: Number(process.env.DB_PORT), database: process.env.DB_NAME,
    user: process.env.DB_USER, password: process.env.DB_PASSWORD, options: "-c default_transaction_read_only=on" });
  t.after(() => readOnlyPool.end());
  assert.equal((await readOnlyPool.query("SHOW transaction_read_only")).rows[0].transaction_read_only, "on");
  const { createAdcsStoreResultCheckpoint } = require("../helpers/adcs-store-result-checkpoint");
  const checkpoint = createAdcsStoreResultCheckpoint({ readOnlyPool, fixture: {
    workspaceId: f.workspaceId, agentId: f.agentId, enrollmentId: job.enrollmentId,
    proofOnly: { receiptId: signedProof.receiptId, originalJobId: job.id, originalClaimId,
      expiresAt: new Date(Date.now() + 120_000).toISOString() },
  } });
  assert.equal((await reportEvidence(firstPass)).evidenceCount, 1);
  await assert.rejects(submit(firstPass, checkpoint.ingestResult), /qualification result acknowledgement unavailable/);
  const observed = checkpoint.observation();
  assert.equal(observed.jobId, proofJobId);
  assert.equal(observed.claimId, proofJob.claim_id);
  assert.equal(observed.outboxPassId, firstPass);
  const recovered = (await pool.query("SELECT status,fingerprint_sha256 FROM managed_certificates WHERE id=$1", [job.subjectId])).rows[0];
  assert.equal(recovered.status, "active");
  assert.equal(recovered.fingerprint_sha256, metadata.fingerprintSha256);
  const mappings = await pool.query(`SELECT mapping.job_id FROM certops_issuance_job_identities mapping
    JOIN certops_certificate_identities identity ON identity.workspace_id=mapping.workspace_id AND identity.id=mapping.identity_id
    WHERE mapping.workspace_id=$1 AND identity.fingerprint_sha256=$2`, [f.workspaceId, metadata.fingerprintSha256]);
  assert.deepEqual(mappings.rows, [{ job_id: issuanceJob.id }]);
  const originalAfter = (await pool.query("SELECT status,needs_operator_reconciliation,reconciliation_reason FROM certificate_jobs WHERE id=$1", [job.id])).rows[0];
  assert.deepEqual(originalAfter, { status: "orphaned_unknown_effect", needs_operator_reconciliation: hasIisConsumers,
    reconciliation_reason: hasIisConsumers ? "installation_verified_iis_reconciliation_required" : "installation_verified_by_proof" });
  assert.equal(auditEvents.filter(action => action === "CERTOPS_ADCS_INSTALLATION_PROOF_RECONCILED").length, 1);
  const mismatched = { ...item, metadata: item.metadata.map(field => field.name === "fingerprintSha256"
    ? { ...field, value: "aa".repeat(32) } : field) };
  await assert.rejects(reportEvidence(replayPass, mismatched), /Ambiguous replay metadata/);
  assert.equal((await reportEvidence(replayPass)).duplicate, true);
  assert.equal((await submit(replayPass, checkpoint.ingestResult)).duplicate, true);
  assert.equal(auditEvents.filter(action => action === "CERTOPS_ADCS_INSTALLATION_PROOF_RECONCILED").length, 1);
  const { rows: transportAudits } = await readOnlyPool.query(`SELECT id,metadata FROM audit_events
    WHERE workspace_id=$1 AND action='CERTOPS_ADCS_STORE_OUTBOX_RECEIPT' AND metadata->>'jobId'=$2 ORDER BY id`,
    [f.workspaceId, proofJobId]);
  assert.deepEqual(transportAudits.map(({ metadata: fact }) => [fact.kind, fact.passId, fact.duplicate]), [
    ["evidence", firstPass, false], ["result", firstPass, false], ["evidence", replayPass, true], ["result", replayPass, true],
  ]);
  for (const [first, duplicate] of [[transportAudits[0], transportAudits[2]], [transportAudits[1], transportAudits[3]]]) {
    assert.equal(duplicate.metadata.originalAuditId, String(first.id));
    assert.equal(duplicate.metadata.attemptSha256, observed.attemptSha256);
    assert.equal(duplicate.metadata.payloadSha256, first.metadata.payloadSha256);
  }
  const missingTx = await pool.connect();
  let missingJob;
  try {
    await missingTx.query("BEGIN");
    const missing = (await issue({ client: missingTx, workspaceId: f.workspaceId, operation: "issue", source: "api", mode: "real", idempotencyKey: randomUUID(),
      assignedAgentId: f.agentId, requestedByUserId: f.actor, payload: { issuerId: f.issuerId, target } })).job;
    missingJob = missing;
    await missingTx.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true,claim_id=$2,attempt_count=1 WHERE id=$1", [missing.id, randomUUID()]);
    const outcome = await recovery.prepareAdcsProofRecoveryTx({ client: missingTx, workspaceId: f.workspaceId, enrollmentId: missing.enrollmentId,
      originalJobId: missing.id, actorUserId: f.actor, reason: "Inspect uncertain installation", audit: async () => {} });
    assert.deepEqual(outcome, { state: "expected_identity_unavailable", created: false });
    const certificate = (await missingTx.query("SELECT reconciliation_reason,fingerprint_sha256 FROM managed_certificates WHERE id=$1", [missing.subjectId])).rows[0];
    assert.equal(certificate.reconciliation_reason, "expected_identity_unavailable");
    assert.equal(certificate.fingerprint_sha256, null);
    await missingTx.query("COMMIT");
  } catch (error) { await missingTx.query("ROLLBACK"); throw error; } finally { missingTx.release(); }
  const express = require("../../apps/api/node_modules/express"), request = require("supertest");
  const app = express(); app.use(express.json());
  app.use((req, _res, next) => { req.user = { id: f.actor }; req.authz = { workspaceRole: "admin" }; req.workspace = { id: f.workspaceId }; req.isAuthenticated = () => true; next(); });
  app.use(require("../../apps/api/routes/certops-enrollments"));
  const completed = await request(app).post(`/api/v1/workspaces/${f.workspaceId}/certops/enrollments/${job.enrollmentId}/recover-installation-proof`)
    .send({ orphanedJobId: job.id, reason: "Inspect uncertain installation" });
  assert.equal(completed.status, 200, JSON.stringify(completed.body));
  assert.equal(completed.body.state, "completed");
  assert.equal(completed.body.job.id, proofJobId);
  assert.equal(completed.body.job.status, "succeeded");
  const route = `/api/v1/workspaces/${f.workspaceId}/certops/enrollments/${missingJob.enrollmentId}/recover-installation-proof`;
  const response = await request(app).post(route).send({ orphanedJobId: missingJob.id, reason: "Inspect uncertain installation" });
  assert.equal(response.status, 200, JSON.stringify(response.body));
  assert.equal(response.body.state, "expected_identity_unavailable");
  const rejected = await request(app).post(route).send({ orphanedJobId: missingJob.id, reason: "Inspect", caEndpoint: "example" });
  assert.equal(rejected.status, 400);
  await pool.query("DELETE FROM workspaces WHERE id=$1", [f.workspaceId]);
  assert.equal(Number((await pool.query("SELECT count(*) FROM certops_adcs_expected_identity_receipts WHERE workspace_id=$1", [f.workspaceId])).rows[0].count), 0);
  assert.equal(Number((await pool.query("SELECT count(*) FROM certops_adcs_proof_recovery_intents WHERE workspace_id=$1", [f.workspaceId])).rows[0].count), 0);
});

test("Windows IIS consent defaults off and cannot be shared across agents or duplicate a selector", async () => {
  const f = await fixture();
  const period = (await pool.query("SELECT id FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL", [f.workspaceId, f.certificate.id])).rows[0];
  assert.ok(period);
  const owner = (await pool.query(`INSERT INTO certops_windows_store_renewal_owners
    (workspace_id,managed_certificate_id,management_period_id,agent_id,store_name)
    VALUES($1,$2,$3,$4,'My') RETURNING id`, [f.workspaceId,f.certificate.id,period.id,f.agentId])).rows[0];
  const target = (await pool.query("INSERT INTO certificate_targets(workspace_id,name,target_type) VALUES($1,'IIS','windows-iis') RETURNING id", [f.workspaceId])).rows[0];
  const args = [f.workspaceId, owner.id, f.agentId, target.id, 'ipport:0.0.0.0:443'];
  const consumer = (await pool.query(`INSERT INTO certops_windows_iis_renewal_consumers
    (workspace_id,owner_id,agent_id,target_id,selector_key) VALUES($1,$2,$3,$4,$5) RETURNING id,automatic_update`, args)).rows[0];
  assert.equal(consumer.automatic_update, false);
  await assert.rejects(pool.query("UPDATE certops_windows_iis_renewal_consumers SET automatic_update=true WHERE id=$1", [consumer.id]), error => error.code === '23514');
  await assert.rejects(pool.query(`INSERT INTO certops_windows_iis_renewal_consumers
    (workspace_id,owner_id,agent_id,target_id,selector_key) VALUES($1,$2,$3,$4,$5)`, args), error => error.code === '23505');
  const other = (await pool.query(`INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status)
    VALUES($1,$2,'Other','0.18.0','1.0.0',$3,$4,'active') RETURNING id`,
    [f.workspaceId,'agent-'+randomUUID(),'ttagent_'+randomBytes(8).toString('hex'),randomBytes(32).toString('hex')])).rows[0];
  await assert.rejects(pool.query(`INSERT INTO certops_windows_iis_renewal_consumers
    (workspace_id,owner_id,agent_id,target_id,selector_key) VALUES($1,$2,$3,$4,$5)`,
    [f.workspaceId,owner.id,other.id,target.id,'ipport:0.0.0.0:8443']), error => error.code === '23503');
  await pool.query("DELETE FROM workspaces WHERE id=$1", [f.workspaceId]);
  assert.equal(Number((await pool.query("SELECT count(*) FROM certops_windows_iis_renewal_consumers WHERE workspace_id=$1", [f.workspaceId])).rows[0].count), 0);
});

test("IIS consent requires a fresh matching Store agent and rejects existing renewal conflicts", async () => {
  const f = await fixture();
  await pool.query("UPDATE certops_agents SET declared_capabilities=declared_capabilities || '[\"windows-store-iis-consumers-v1\"]'::jsonb,capabilities_updated_at=NOW() WHERE id=$1", [f.agentId]);
  const profileTarget = { type: 'windows-cert-store', store: 'My', reference: 'app.example.com' };
  await pool.query("UPDATE certificate_profiles SET public_metadata=jsonb_set(public_metadata,'{renewalProfile,target}',$2::jsonb) WHERE id=$1", [f.profile.id, JSON.stringify(profileTarget)]);
  await pool.query("UPDATE managed_certificates SET deployed_agent_id=$2 WHERE id=$1", [f.certificate.id, f.agentId]);
  const agent = (await pool.query("UPDATE certops_agents SET last_seen_at=NOW() WHERE id=$1 RETURNING agent_id", [f.agentId])).rows[0];
  const period = (await pool.query("SELECT id FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL", [f.workspaceId, f.certificate.id])).rows[0];
  await pool.query("UPDATE certops_management_periods SET renewal_profile_id=$2 WHERE id=$1", [period.id, f.profile.id]);
  const bindingCert = (await pool.query(`INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,name,status)
    VALUES($1,'agent_windows',$2,$3,'IIS','discovered') RETURNING id`, [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256])).rows[0];
  const target = (await pool.query(`INSERT INTO certificate_targets(workspace_id,name,target_type,source,source_ref,location_kind,
      windows_store,windows_site,windows_port,public_metadata)
    VALUES($1,'IIS','windows-iis','agent_windows',$2,'iis_binding','My','Default Web Site',443,$3::jsonb) RETURNING id`,
    [f.workspaceId,randomUUID(),JSON.stringify({ agentId: agent.agent_id })])).rows[0];
  const sourceRef = randomUUID();
  // A native rebind keeps the selector and replaces the fingerprint. The
  // inventory trigger stamps absence on the old row at the same instant,
  // and UUID order alone would choose the old row in this fixture.
  const priorFingerprint = randomBytes(32).toString("hex");
  await pool.query(`INSERT INTO certificate_instances(id,workspace_id,managed_certificate_id,target_id,status,source,source_ref,
      location_kind,observed_fingerprint_sha256,observed_at)
    VALUES('ffffffff-ffff-4fff-bfff-ffffffffffff',$1,$2,$3,'discovered','agent_windows',$4,'iis_binding',$5,NOW()-interval '1 minute')`,
    [f.workspaceId,bindingCert.id,target.id,sourceRef,priorFingerprint]);
  await pool.query(`INSERT INTO certificate_instances(workspace_id,managed_certificate_id,target_id,status,source,source_ref,
      location_kind,observed_fingerprint_sha256,observed_at) VALUES($1,$2,$3,'discovered','agent_windows',$4,'iis_binding',$5,NOW())`,
    [f.workspaceId,bindingCert.id,target.id,sourceRef,f.certificate.fingerprint_sha256]);
  const capture = await pool.query(`SELECT presence_state,captured_at FROM certificate_instances
    WHERE workspace_id=$1 AND target_id=$2 ORDER BY presence_state`, [f.workspaceId,target.id]);
  assert.deepEqual(capture.rows.map(row => row.presence_state), ["confirmed_absent","confirmed_present"]);
  assert.deepEqual(capture.rows[0].captured_at, capture.rows[1].captured_at);

  const client = await pool.connect();
  const { assertIndependentIisTarget, enableWindowsIisConsumer } = require('../../apps/api/services/certops/windowsIisConsent');
  try {
    await assert.rejects(assertIndependentIisTarget({ client, workspaceId: f.workspaceId, agentId: f.agentId,
      target: { type: "windows-iis", store: "My", reference: profileTarget.reference, binding: { site: "Default Web Site", port: 443 } },
    }), error => error.code === "CERTOPS_WINDOWS_CONSENT_REFUSED");
    await pool.query("UPDATE certificate_targets SET public_metadata=public_metadata || '{\"observationOnly\":true,\"boundAddress\":\"192.0.2.10\"}'::jsonb WHERE id=$1", [target.id]);
    await client.query('BEGIN');
    await assert.rejects(enableWindowsIisConsumer({ client, workspaceId: f.workspaceId, periodId: period.id,
      targetId: target.id, actorUserId: f.actor, audit: async () => {} }), error => error.code === 'CERTOPS_WINDOWS_CONSENT_REFUSED');
    await client.query('ROLLBACK');
    await pool.query("UPDATE certificate_targets SET public_metadata=public_metadata - 'observationOnly' - 'boundAddress' WHERE id=$1", [target.id]);
    await client.query('BEGIN');
    const created = await enableWindowsIisConsumer({ client, workspaceId: f.workspaceId, periodId: period.id,
      targetId: target.id, actorUserId: f.actor, audit: async () => {} });
    assert.ok(created.id);
    assert.equal((await client.query('SELECT automatic_update FROM certops_windows_iis_renewal_consumers WHERE id=$1', [created.id])).rows[0].automatic_update, true);
    await client.query('COMMIT');
    const snapshot = require('../../apps/api/services/certops/windowsIisConsent').snapshotWindowsIisConsumers;
    const snapshotArgs = { client,workspaceId:f.workspaceId,certificateId:f.certificate.id,agentId:f.agentId };
    const included = await snapshot(snapshotArgs);
    assert.equal(included.length, 1);
    assert.equal(included[0].consumerId, created.id);
    assert.equal(included[0].authorizationRevision, created.authorizationRevision);
    const identity=(await pool.query('SELECT current_identity_id FROM certops_management_periods WHERE id=$1',[period.id])).rows[0].current_identity_id;
    const listed=await require('../../apps/api/services/certops/windowsIisConsent').listWindowsRenewal({ client,workspaceId:f.workspaceId,identityId:identity });
    assert.equal(listed.groups.length,1);
    assert.equal(listed.groups[0].bindings[0].automaticUpdate,true);
    assert.equal(listed.groups[0].bindings[0].relationship,"observed");
    const enrollment = await manual(f, { target: profileTarget });
    const claim = randomUUID();
    await pool.query(`UPDATE certificate_jobs SET status='running',claimed_by_agent_id=$2,claim_id=$3,
      lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1`,
      [enrollment.jobId,f.agentId,claim]);
    const frozen = (await pool.query("SELECT convert_from(snapshot_bytes,'UTF8')::jsonb AS snapshot FROM certificate_enrollments WHERE id=$1", [enrollment.enrollmentId])).rows[0].snapshot;
    assert.equal(frozen.iisConsumers[0].consumerId, created.id);
    assert.equal(frozen.iisConsumers[0].authorizationRevision, created.authorizationRevision);
    const authorize = require('../../apps/api/services/certops/windowsIisConsent').authorizeWindowsIisConsumer;
    const check = { client,agent: { id:f.agentId,workspaceId:f.workspaceId },jobId:enrollment.jobId,
      claimId:claim,consumerId:created.id,authorizationRevision:created.authorizationRevision };
    assert.equal(await authorize(check), true);
    // A historical wildcard consent cannot follow a later specific listener.
    await pool.query("UPDATE certificate_targets SET public_metadata=jsonb_set(public_metadata,'{boundAddress}',to_jsonb('192.0.2.10'::text)) WHERE id=$1", [target.id]);
    assert.deepEqual(await snapshot(snapshotArgs), []);
    assert.equal(await authorize(check), false);
    await pool.query("UPDATE certificate_targets SET public_metadata=jsonb_set(public_metadata,'{boundAddress}',to_jsonb('::1'::text)) WHERE id=$1", [target.id]);
    assert.deepEqual(await snapshot(snapshotArgs), []);
    assert.equal(await authorize(check), false);
    await pool.query("UPDATE certificate_targets SET public_metadata=jsonb_set(public_metadata,'{boundAddress}',to_jsonb('0.0.0.0'::text)) WHERE id=$1", [target.id]);
    assert.equal(await authorize(check), true);
    await pool.query("UPDATE certificate_targets SET public_metadata=public_metadata - 'boundAddress' WHERE id=$1", [target.id]);
    const previousSource = (await pool.query("SELECT source_ref FROM certificate_targets WHERE id=$1", [target.id])).rows[0].source_ref;
    await pool.query("UPDATE certificate_targets SET source_ref=$2 WHERE id=$1", [target.id, "agent/host/iis_binding/Site:443@192.0.2.10"]);
    assert.deepEqual(await snapshot(snapshotArgs), []);
    assert.equal(await authorize(check), false);
    await pool.query("UPDATE certificate_targets SET source_ref=$2,windows_sni_host=$3 WHERE id=$1", [target.id, previousSource, "www.example.test"]);
    assert.deepEqual(await snapshot(snapshotArgs), []);
    assert.equal(await authorize(check), false);
    await pool.query("UPDATE certificate_targets SET windows_sni_host=NULL WHERE id=$1", [target.id]);
    assert.equal(await authorize(check), true);
    await pool.query("UPDATE certificate_targets SET public_metadata=public_metadata || '{\"observationOnly\":true}'::jsonb WHERE id=$1", [target.id]);
    assert.deepEqual(await snapshot(snapshotArgs), []);
    assert.equal(await authorize(check), false);
    await pool.query("UPDATE certificate_targets SET public_metadata=public_metadata - 'observationOnly' WHERE id=$1", [target.id]);
    assert.equal(await authorize({ ...check, claimId:randomUUID() }), false);
    assert.equal(await authorize({ ...check, authorizationRevision:created.authorizationRevision+1 }), false);
    await pool.query("UPDATE certops_agents SET status='offline' WHERE id=$1", [f.agentId]);
    await client.query('BEGIN');
    const disabled = await require('../../apps/api/services/certops/windowsIisConsent').disableWindowsIisConsumer({
      client, workspaceId: f.workspaceId, consumerId: created.id, actorUserId: f.actor, audit: async () => {} });
    assert.ok(disabled.authorizationRevision > created.authorizationRevision);
    assert.equal((await client.query('SELECT automatic_update FROM certops_windows_iis_renewal_consumers WHERE id=$1', [created.id])).rows[0].automatic_update, false);
    await client.query('COMMIT');
    assert.equal(await authorize(check), false);
    assert.deepEqual(await snapshot(snapshotArgs), []);
    await pool.query("UPDATE certops_agents SET status='active',last_seen_at=NOW() WHERE id=$1", [f.agentId]);
    assert.equal(await authorize(check), false);
    await pool.query("UPDATE certificate_targets SET windows_store='WebHosting' WHERE id=$1", [target.id]);
    await client.query('BEGIN');
    await assert.rejects(enableWindowsIisConsumer({ client, workspaceId: f.workspaceId, periodId: period.id,
      targetId: target.id, actorUserId: f.actor, audit: async () => {} }), error => error.code === 'CERTOPS_WINDOWS_CONSENT_REFUSED');
    await client.query('ROLLBACK');
    await pool.query("UPDATE certificate_targets SET windows_store='My' WHERE id=$1", [target.id]);
    await pool.query('UPDATE certops_management_periods SET renewal_profile_id=$2 WHERE managed_certificate_id=$1 AND ended_at IS NULL', [bindingCert.id,f.profile.id]);
    await client.query('BEGIN');
    await assert.rejects(enableWindowsIisConsumer({ client, workspaceId: f.workspaceId, periodId: period.id,
      targetId: target.id, actorUserId: f.actor, audit: async () => {} }), error => error.code === 'CERTOPS_WINDOWS_CONSENT_REFUSED');
    await client.query('ROLLBACK');
  } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
});

test("management attachment refuses a second renewal owner before IIS consent exists", async () => {
  const f = await fixture();
  const target = { ...TARGET, store: "My" };
  const { replaceManagingSource } = require("../../apps/api/services/certops/certificateIdentity");
  const { assertIndependentIisTarget } = require("../../apps/api/services/certops/windowsIisConsent");
  const createProfile = (name, destination) => profiles.createAdcsRenewalProfile({
    dbPool: pool, workspaceId: f.workspaceId, actorUserId: f.actor,
    body: { name, issuerId: f.issuerId, keyAlgorithm: "rsa", keySize: 2048, target: destination },
  });
  const storeProfile = await createProfile("Store", { type: "windows-cert-store", reference: target.reference, store: "My" });
  const iisProfile = await createProfile("IIS", target);
  await pool.query("UPDATE managed_certificates SET deployed_agent_id=$2 WHERE id=$1", [f.certificate.id, f.agentId]);
  const agent = (await pool.query("SELECT agent_id FROM certops_agents WHERE id=$1", [f.agentId])).rows[0];
  const binding = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,status,deployed_agent_id,key_mode)
    VALUES($1,'agent_windows',$2,$3,'IIS','discovered',$4,'os-store-managed') RETURNING id`,
  [f.workspaceId, `${agent.agent_id}/host/iis_binding/Shop:443`, f.certificate.fingerprint_sha256, f.agentId])).rows[0];
  const listener = (await pool.query(`INSERT INTO certificate_targets
    (workspace_id,name,target_type,source,source_ref,location_kind,windows_store,windows_site,windows_port,public_metadata)
    VALUES($1,'IIS','windows-iis','agent_windows',$2,'iis_binding','My','Shop',443,$3::jsonb) RETURNING id`,
  [f.workspaceId, randomUUID(), JSON.stringify({ agentId: agent.agent_id })])).rows[0];
  await pool.query(`INSERT INTO certificate_instances
    (workspace_id,managed_certificate_id,target_id,status,source,source_ref,location_kind,
     observed_fingerprint_sha256,observed_at,presence_state)
    VALUES($1,$2,$3,'discovered','agent_windows',$4,'iis_binding',$5,NOW(),'confirmed_present')`,
  [f.workspaceId,binding.id,listener.id,randomUUID(),f.certificate.fingerprint_sha256]);
  const replace = async (id, profileId) => {
    const period = (await pool.query(`SELECT id FROM certops_management_periods
      WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL`, [f.workspaceId, id])).rows[0];
    return replaceManagingSource({ workspaceId: f.workspaceId, periodId: period?.id, managedCertificateId: id,
      renewalProfileId: profileId, automationEnabled: Boolean(profileId), actorUserId: f.actor });
  };
  const refused = error => error.code === "CERTOPS_WINDOWS_CONSENT_REFUSED";

  // Both directions share the workspace lock, so one attachment wins and
  // the refused transaction preserves the other registration.
  const attempts = await Promise.allSettled([
    replace(f.certificate.id, storeProfile.id),
    replace(binding.id, iisProfile.id),
  ]);
  assert.equal(attempts.filter(result => result.status === "fulfilled").length, 1);
  assert.ok(refused(attempts.find(result => result.status === "rejected").reason));
  if (attempts[1].status === "fulfilled") {
    await replace(binding.id, null);
    await replace(f.certificate.id, storeProfile.id);
  }

  assert.equal(Number((await pool.query("SELECT count(*) FROM certops_windows_iis_renewal_consumers WHERE workspace_id=$1",
    [f.workspaceId])).rows[0].count), 0);
  await assert.rejects(replace(f.certificate.id, iisProfile.id), refused);
  const stillStore = await pool.query(`SELECT renewal_profile_id FROM certops_management_periods
    WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL`, [f.workspaceId, f.certificate.id]);
  assert.equal(stillStore.rows[0].renewal_profile_id, storeProfile.id);
  await assert.rejects(replace(binding.id, iisProfile.id), refused);
  const stillTracked = await pool.query(`SELECT renewal_profile_id FROM certops_management_periods
    WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL`, [f.workspaceId, binding.id]);
  assert.equal(stillTracked.rows[0].renewal_profile_id, null);

  const gate = { client: pool, workspaceId: f.workspaceId, agentId: f.agentId, target };
  await assert.rejects(assertIndependentIisTarget(gate), refused);
  await assert.rejects(manual(f, { certificateId: binding.id, target }), refused);
  assert.equal(Number((await pool.query("SELECT count(*) FROM certificate_enrollments WHERE certificate_id=$1",
    [binding.id])).rows[0].count), 0);
  await assertIndependentIisTarget({ ...gate, target: { ...target, binding: { ...target.binding, port: 444 } } });
  await pool.query("UPDATE certops_agents SET status='offline' WHERE id=$1", [f.agentId]);
  await assert.rejects(assertIndependentIisTarget(gate), refused);
  await pool.query("UPDATE certificate_instances SET presence_state='confirmed_absent' WHERE target_id=$1", [listener.id]);
  await assertIndependentIisTarget(gate);

  const credential = randomUUID();
  await pool.query(`UPDATE certops_agents SET credential_hash=$2,status='active',last_seen_at=NOW(),
    declared_capabilities=declared_capabilities || '["windows-cert-store-v1","iis-binding-v1"]'::jsonb, capabilities_updated_at=NOW()
    WHERE id=$1`, [f.agentId, require("node:crypto").createHash("sha256").update(credential).digest("hex")]);
  const queued = await manual(f, { certificateId: binding.id, target });
  const claim = () => require("../../apps/api/services/certops/agentDispatch").claimJobs({
    dbPool: pool,
    agent: require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({
      id: f.agentId, agentId: agent.agent_id, workspaceId: f.workspaceId, status: "active",
      platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1",
    }, credential),
    body: { maxJobs: 1, supportedActions: ["renew"] },
    env: { CERTOPS_ENABLED: "true" },
    deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job }) => job },
  });
  await pool.query("UPDATE certificate_instances SET presence_state='confirmed_present' WHERE target_id=$1", [listener.id]);
  assert.deepEqual((await claim()).jobs, []);
  const jobDetails = () => require("../../apps/api/services/certops/jobs").getCertificateJobById({
    client: pool, workspaceId: f.workspaceId, jobId: queued.jobId,
  });
  const held = await jobDetails();
  assert.equal(held.status, "pending");
  assert.equal(held.errorCode, "CERTOPS_IIS_STORE_OWNERSHIP_CHANGED");
  assert.equal(held.pendingReason.code, "iis_store_ownership_changed");
  assert.match(held.pendingReason.message, /Cancel this queued enrollment/);
  await pool.query("UPDATE certificate_instances SET presence_state='confirmed_absent' WHERE target_id=$1", [listener.id]);
  assert.deepEqual((await claim()).jobs, [], "an older IIS enrollment must remain held when the observed binding changes");
  await enrollments.cancelEnrollment({ client: pool, workspaceId: f.workspaceId,
    enrollmentId: queued.enrollmentId, actorUserId: f.actor, audit: async () => {} });
  assert.equal((await jobDetails()).status, "cancelled");
  const replacement = await manual(f, { certificateId: binding.id, target });
  assert.equal((await claim()).jobs[0]?.jobId, replacement.jobId);
});

test("Store renewal admits one registration per agent and fingerprint and defers older ambiguous jobs", async () => {
  const f = await fixture();
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const credential = randomUUID();
  const agent = (await pool.query(`UPDATE certops_agents SET credential_hash=$2,last_seen_at=NOW(),
    declared_capabilities=declared_capabilities || '["windows-cert-store-v1"]'::jsonb, capabilities_updated_at=NOW()
    WHERE id=$1 RETURNING agent_id`, [f.agentId, require("node:crypto").createHash("sha256").update(credential).digest("hex")])).rows[0];
  await pool.query(`UPDATE certificate_profiles SET public_metadata=jsonb_set(public_metadata,'{renewalProfile,target}',$2::jsonb)
    WHERE id=$1`, [f.profile.id, JSON.stringify(target)]);
  await pool.query(`UPDATE managed_certificates SET source='agent_windows',source_ref=$2, key_mode='os-store-managed',
    deployed_agent_id=$3 WHERE id=$1`, [f.certificate.id, `${agent.agent_id}/host-a/windows_store_v2/LocalMachine/My/leaf`, f.agentId]);
  const duplicate = (await pool.query(`INSERT INTO managed_certificates
    (workspace_id,source,source_ref,fingerprint_sha256,name,common_name,status,not_after,key_mode,deployed_agent_id)
    SELECT workspace_id,source,$2,fingerprint_sha256,name,common_name,status,not_after,key_mode,deployed_agent_id
    FROM managed_certificates WHERE id=$1 RETURNING id`,
  [f.certificate.id, `${agent.agent_id}/host-b/windows_store_v2/LocalMachine/My/leaf`])).rows[0];
  const identity = require("../../apps/api/services/certops/certificateIdentity");
  const periodFor = async id => (await pool.query(`SELECT * FROM certops_management_periods
    WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL`, [f.workspaceId, id])).rows[0];
  const attach = async id => identity.replaceManagingSource({ client: pool, workspaceId: f.workspaceId,
    managedCertificateId: id, periodId: (await periodFor(id)).id, renewalProfileId: f.profile.id,
    automationEnabled: true, actorUserId: f.actor });
  const isCompetingOwner = error => error.code === "CERTOPS_WINDOWS_CONSENT_REFUSED" &&
    /competing Windows Store renewal/.test(error.message);
  const ids = [f.certificate.id, duplicate.id];
  const results = await Promise.allSettled(ids.map(attach));
  const winnerIndex = results.findIndex(result => result.status === "fulfilled");
  assert.notEqual(winnerIndex, -1);
  assert.ok(isCompetingOwner(results[1 - winnerIndex].reason));
  const [winner, other] = [ids[winnerIndex], ids[1 - winnerIndex]];
  assert.equal((await periodFor(other)).automation_enabled, false);

  const queued = await manual(f, { certificateId: winner, target });
  const otherPeriod = await periodFor(other);
  // Inspect a previously admitted configuration using production paths.
  await pool.query(`UPDATE certops_management_periods SET renewal_profile_id=$2,automation_enabled=true WHERE id=$1`,
    [otherPeriod.id, f.profile.id]);
  await assert.rejects(manual(f, { certificateId: other, target }), isCompetingOwner);
  const dispatch = require("../../apps/api/services/certops/agentDispatch");
  const storeAgent = require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({
    id: f.agentId, agentId: agent.agent_id, workspaceId: f.workspaceId, status: "active",
    platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1",
  }, credential);
  const claim = () => dispatch.claimJobs({ dbPool: pool, agent: storeAgent,
    body: { maxJobs: 1, supportedActions: ["renew"] }, env: { CERTOPS_ENABLED: "true" },
    deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job }) => job },
  });
  assert.deepEqual((await claim()).jobs, []);
  await identity.stopManagingSource({ client: pool, workspaceId: f.workspaceId, periodId: otherPeriod.id, actorUserId: f.actor });
  const claimed = (await claim()).jobs[0];
  assert.equal(claimed.jobId, queued.jobId);
  const renewLease = () => dispatch.renewJobLease({ dbPool: pool, agent: storeAgent,
    jobId: claimed.jobId, claimId: claimed.claimId, envelope: {},
    deps: { enforceAgentSequence: async () => {},
      extendJobNonceExpiry: async () => ({ expiresAt: new Date(Date.now() + 60000).toISOString() }) },
  });
  assert.equal((await renewLease()).status, "running");
  const tracked = await identity.readdManagingSource({ client: pool, workspaceId: f.workspaceId,
    managedCertificateId: other, renewalProfileId: null, automationEnabled: false, actorUserId: f.actor });
  await pool.query("UPDATE certops_management_periods SET renewal_profile_id=$2,automation_enabled=true WHERE id=$1",
    [tracked.periodId, f.profile.id]);
  const stillRunning = await renewLease();
  assert.equal(stillRunning.status, "running");
  assert.equal(stillRunning.claimId, claimed.claimId);
});

test("Store renewal limits IIS consent under concurrent enablement and survives older oversized sets", async () => {
  const f = await fixture();
  const target = { type: "windows-cert-store", reference: TARGET.reference, store: "My" };
  const agent = (await pool.query(`UPDATE certops_agents SET last_seen_at=NOW(),
    declared_capabilities=declared_capabilities || '["windows-store-iis-consumers-v1"]'::jsonb,
    capabilities_updated_at=NOW() WHERE id=$1 RETURNING agent_id`, [f.agentId])).rows[0];
  await pool.query(`UPDATE certificate_profiles SET public_metadata=jsonb_set(public_metadata,'{renewalProfile,target}',$2::jsonb)
    WHERE id=$1`, [f.profile.id, JSON.stringify(target)]);
  await pool.query("UPDATE managed_certificates SET deployed_agent_id=$2 WHERE id=$1", [f.certificate.id, f.agentId]);
  const period = (await pool.query(`UPDATE certops_management_periods SET renewal_profile_id=$3
    WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL RETURNING id,current_identity_id`,
  [f.workspaceId, f.certificate.id, f.profile.id])).rows[0];
  const listenerCert = (await pool.query(`INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,name,status)
    VALUES($1,'agent_windows',$2,$3,'IIS','discovered') RETURNING id`,
  [f.workspaceId, randomUUID(), f.certificate.fingerprint_sha256])).rows[0];
  const listeners = (await pool.query(`INSERT INTO certificate_targets(workspace_id,name,target_type,source,source_ref,location_kind,
      windows_store,windows_site,windows_port,public_metadata)
    SELECT $1,'IIS','windows-iis','agent_windows','iis-cap-test:' || port,'iis_binding','My','Default Web Site',
      port,jsonb_build_object('agentId',$2::text)
    FROM generate_series(8400,8433) AS port RETURNING id,windows_port`, [f.workspaceId, agent.agent_id])).rows
    .sort((a, b) => a.windows_port - b.windows_port);
  await pool.query(`INSERT INTO certificate_instances
    (workspace_id,managed_certificate_id,target_id,status,source,source_ref,location_kind,observed_fingerprint_sha256,observed_at)
    SELECT workspace_id,$2,id,'discovered','agent_windows',source_ref,'iis_binding',$3,NOW()
    FROM certificate_targets WHERE workspace_id=$1 AND id=ANY($4::uuid[])`,
  [f.workspaceId, listenerCert.id, f.certificate.fingerprint_sha256, listeners.map(listener => listener.id)]);
  const { authorizeWindowsIisConsumer, listWindowsRenewal, setWindowsIisConsumer, snapshotWindowsIisConsumers } =
    require("../../apps/api/services/certops/windowsIisConsent");
  const consent = (listener, enabled = true) => setWindowsIisConsumer({ dbPool: pool, workspaceId: f.workspaceId,
    periodId: period.id, targetId: listener.id, enabled, actorUserId: f.actor });
  const snapshot = () => snapshotWindowsIisConsumers({ client: pool, workspaceId: f.workspaceId,
    certificateId: f.certificate.id, agentId: f.agentId });
  const first = await consent(listeners[0]);
  for (const listener of listeners.slice(1, 31)) await consent(listener);
  const candidates = listeners.slice(31, 33);
  const results = await Promise.allSettled(candidates.map(listener => consent(listener)));
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
  const rejectedIndex = results.findIndex(result => result.status === "rejected");
  assert.equal(results[rejectedIndex].reason.code, "CERTOPS_WINDOWS_CONSENT_REFUSED");
  assert.match(results[rejectedIndex].reason.message, /at most 32/);
  assert.deepEqual(await consent(listeners[0]), first);
  assert.equal((await snapshot()).length, 32);
  const listed = await listWindowsRenewal({ client: pool, workspaceId: f.workspaceId, identityId: period.current_identity_id });
  assert.equal(listed.groups[0].bindings.find(binding => binding.targetId === candidates[rejectedIndex].id).canEnable, false);
  await consent(listeners[0], false);
  await consent(candidates[rejectedIndex]);
  const capped = await snapshot();
  assert.equal(capped.length, 32);

  const overflow = listeners[33];
  const { iisSelectorKey } = require("../../apps/api/services/certops/windowsRenewalOwnership");
  const earlier = await manual(f, { target });
  const claimId = randomUUID();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(`UPDATE certificate_jobs SET status='running',claimed_by_agent_id=$2,claim_id=$3,
      lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1`, [earlier.jobId, f.agentId, claimId]);
    const { consumerId, authorizationRevision } = capped[0];
    const canUpdate = () => authorizeWindowsIisConsumer({ client, agent: { id: f.agentId, workspaceId: f.workspaceId },
      jobId: earlier.jobId, claimId, consumerId, authorizationRevision });
    assert.equal(await canUpdate(), true);
    await pool.query(`INSERT INTO certops_windows_iis_renewal_consumers
      (workspace_id,owner_id,agent_id,target_id,selector_key,automatic_update,authorized_by,authorized_at)
      SELECT workspace_id,id,agent_id,$3,$4,true,$5,clock_timestamp()
      FROM certops_windows_store_renewal_owners WHERE workspace_id=$1 AND management_period_id=$2`,
    [f.workspaceId, period.id, overflow.id, iisSelectorKey({ port: overflow.windows_port }), f.actor]);
    assert.equal(await canUpdate(), false, "an earlier signed set cannot authorize an IIS update after the cap is exceeded");
  } finally {
    await client.query("ROLLBACK");
    client.release();
  }
  await enrollments.cancelEnrollment({ client: pool, workspaceId: f.workspaceId,
    enrollmentId: earlier.enrollmentId, actorUserId: f.actor, audit: async () => {} });
  assert.deepEqual(await snapshot(), []);
  const oversized = await listWindowsRenewal({ client: pool, workspaceId: f.workspaceId, identityId: period.current_identity_id });
  assert.equal(oversized.groups[0].ready, false);
  assert.match(oversized.groups[0].readinessReason, /at most 32/);
  const enrollment = await manual(f, { target });
  const frozen = (await pool.query("SELECT convert_from(snapshot_bytes,'UTF8')::jsonb AS snapshot FROM certificate_enrollments WHERE id=$1",
    [enrollment.enrollmentId])).rows[0].snapshot;
  assert.deepEqual(frozen.iisConsumers || [], []);
  await consent(overflow, false);
  assert.equal((await snapshot()).length, 32);
});

test("detaching renewal leaves inventory free to update the same certificate", async () => {
  const { detachRenewalProfile } = require("../../apps/api/services/certops/renewalAdoption");
  const f = await fixture();
  const token = (await pool.query(`INSERT INTO tokens(user_id,workspace_id,created_by,name,expiration,type,category)
    VALUES($1,$2,$1,'Observed certificate',CURRENT_DATE + 30,'ssl_cert','cert') RETURNING id`, [f.actor, f.workspaceId])).rows[0].id;
  await pool.query("UPDATE managed_certificates SET token_id=$1 WHERE id=$2", [token, f.certificate.id]);
  const inventory = await pool.connect();
  const detach = await pool.connect();
  let pending;
  try {
    await inventory.query("BEGIN");
    await inventory.query("SELECT id FROM tokens WHERE id=$1 FOR UPDATE", [token]);
    pending = Promise.allSettled([detachRenewalProfile({
      dbPool: { connect: async () => ({ query: detach.query.bind(detach), release() {} }) },
      workspaceId: f.workspaceId, certificateId: f.certificate.id, actorUserId: f.actor,
    })]);
    // Wait until PostgreSQL confirms the ordering instead of relying on timing.
    const deadline = Date.now() + 5000;
    while (true) {
      const { rows } = await pool.query("SELECT $1 = ANY(pg_blocking_pids($2)) AS waiting",
        [inventory.processID, detach.processID]);
      if (rows[0].waiting) break;
      assert.ok(Date.now() < deadline, "detach did not wait on the inventory token");
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    // The lifecycle trigger also locks the token. Taking the certificate first
    // would leave inventory blocked here and create a cycle on its next write.
    await inventory.query("SELECT id FROM managed_certificates WHERE id=$1 FOR UPDATE NOWAIT", [f.certificate.id]);
    await inventory.query("UPDATE managed_certificates SET name='Refreshed' WHERE id=$1", [f.certificate.id]);
    await inventory.query("COMMIT");
    const [result] = await pending;
    if (result.status === "rejected") throw result.reason;
    assert.equal(result.value.detachedProfileId, String(f.profile.id));
    const { rows } = await pool.query("SELECT name,profile_id,token_id FROM managed_certificates WHERE id=$1", [f.certificate.id]);
    assert.deepEqual(rows[0], { name: "Refreshed", profile_id: null, token_id: token });
  } finally {
    await inventory.query("ROLLBACK");
    await pending;
    detach.release();
    inventory.release();
  }
});
