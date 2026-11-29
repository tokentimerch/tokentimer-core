"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, randomBytes, randomUUID, X509Certificate } = require("node:crypto");
const { readFileSync, realpathSync } = require("node:fs");
const { createRequire } = require("node:module");
const { join, isAbsolute } = require("node:path");
const { test } = require("node:test");

const candidateSha = "0aa415ad05e26243baebe2b12023d47c2d0dddcb";
const [firstArg, secondArg] = process.argv.slice(2);
const explicitRoot = secondArg ? firstArg : process.env.TT_IIS_OBSERVATION_CORE;
const evidencePath = secondArg || process.env.TT_IIS_OBSERVATION_EVIDENCE || firstArg;
assert.ok(explicitRoot && isAbsolute(explicitRoot), "Set TT_IIS_OBSERVATION_CORE to the exact absolute Core checkout.");
assert.ok(evidencePath === "--smoke-fixture" || (evidencePath && isAbsolute(evidencePath)), "Pass a probe receipt by absolute path.");
const root = realpathSync(explicitRoot);
const git = (...args) => execFileSync("git", ["-c", "safe.directory=" + root.replaceAll("\\", "/"), ...args], { cwd: root, encoding: "utf8", env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" } }).trim();
assert.equal(git("rev-parse", "HEAD"), candidateSha, "Wrong Core candidate.");
assert.equal(git("status", "--porcelain", "--untracked-files=no", "--", "apps/api", "packages"), "", "Candidate runtime is dirty.");

const db = {
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  connectionTimeoutMillis: 5000,
};
assert.equal(db.host, "127.0.0.1", "A dedicated loopback PostgreSQL instance is required.");
assert.ok(Number.isInteger(db.port) && db.port > 0 && db.port <= 65535);
assert.match(db.database || "", /^tt_iis_observation_[a-z0-9_]{1,35}$/);
assert.ok(db.user && db.password, "Set credentials for the disposable migrated fixture database.");
process.env.NODE_ENV = "test";
process.env.CERTOPS_ENABLED = "true";

const fromCore = createRequire(join(root, "package.json"));
const { Pool } = fromCore("pg");
const { bindAuthenticatedAgent } = fromCore("./apps/api/services/certops/agentCredentialFence.js");
const { normalizeAgentFilesystemObservation, persistAgentDiscoveryEvidenceBatch } = fromCore("./apps/api/services/certops/agentObservations.js");
const { loadWindowsRenewalTopology } = fromCore("./apps/api/services/certops/renewalAdoption.js");
const { assertIndependentIisTarget, setWindowsIisConsumer, snapshotWindowsIisConsumers } = fromCore("./apps/api/services/certops/windowsIisConsent.js");

function smokeReceipt() {
  const fixture = new X509Certificate(readFileSync(join(root, "tests/fixtures/certops-public-observation.txt")));
  const siteName = "TokenTimer IIS observation fixture";
  const boundAddress = "127.0.0.1";
  const port = 18450;
  const fingerprintSha256 = fixture.fingerprint256.replaceAll(":", "").toLowerCase();
  return {
    schemaVersion: 1, candidateSha, siteName, boundAddress, port, fingerprintSha256,
    evidenceItem: {
      eventType: "certificate.observed", evidenceId: randomUUID(), observedAt: new Date().toISOString(), fingerprintSha256,
      metadata: Object.entries({
        locationKind: "iis_binding", locationSlot: siteName + ":" + port + "@" + boundAddress,
        targetHost: "iis-fixture.example.test", siteName, boundAddress, port: String(port),
        storeLocation: "LocalMachine", storeName: "My", keyPresent: true, thumbprint: fixture.fingerprint.replaceAll(":", ""),
        subject: fixture.subject, issuer: fixture.issuer, subjectAltNames: fixture.subjectAltName,
        notBefore: new Date(fixture.validFrom).toISOString(), notAfter: new Date(fixture.validTo).toISOString(),
      }).map(([name, value]) => ({ name, value })),
    },
  };
}

const smoke = evidencePath === "--smoke-fixture";
const raw = smoke ? Buffer.from(JSON.stringify(smokeReceipt())) : readFileSync(evidencePath);
assert.ok(raw.length <= 128 * 1024, "Probe receipt is too large.");
const receipt = JSON.parse(raw.toString("utf8").replace(/^\uFEFF/, ""));
assert.equal(receipt.schemaVersion, 1);
assert.equal(receipt.candidateSha, candidateSha);
assert.equal(receipt.boundAddress, "127.0.0.1");
assert.ok(Number.isInteger(receipt.port) && receipt.port >= 1024 && receipt.port <= 65535);
assert.match(receipt.fingerprintSha256, /^[0-9a-f]{64}$/);
assert.equal(receipt.evidenceItem.fingerprintSha256, receipt.fingerprintSha256);

test("explicit non-SNI discovery remains observation-only for Store consent", { timeout: 30000 }, async () => {
  const dnsNamePattern = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?$/i;
  const normalized = normalizeAgentFilesystemObservation({ agent: { hostname: "iis-fixture.example.test" }, evidenceItem: receipt.evidenceItem });
  const { windowsFields, publicCertificate } = normalized;
  assert.equal(normalized.locationKind, "iis_binding");
  assert.equal(normalized.keyPresent, true);
  assert.equal(windowsFields.boundAddress, receipt.boundAddress);
  assert.equal(windowsFields.port, receipt.port);
  assert.equal(windowsFields.siteName, receipt.siteName);
  assert.equal(windowsFields.storeLocation, "LocalMachine");
  assert.equal(windowsFields.storeName, "My");
  assert.ok(!windowsFields.sniHost);
  assert.ok(Date.now() - Date.parse(normalized.observedAt) >= 0 && Date.now() - Date.parse(normalized.observedAt) < 86400000, "Need a current native discovery record.");
  const selector = publicCertificate.subjectAltNames.find(name => dnsNamePattern.test(name));
  assert.ok(selector, "Fixture discovery must report a DNS SAN for the exact-owner topology check.");
  const pool = new Pool(db);
  const workspaceId = randomUUID();
  let actor, workspaceCreated = false;
  try {
    const identity = (await pool.query("SELECT current_database() AS name, to_regclass('certops_windows_iis_renewal_consumers') IS NOT NULL AS migrated")).rows[0];
    assert.deepEqual(identity, { name: db.database, migrated: true });
    assert.equal((await pool.query("SELECT count(*)::int AS total FROM workspaces")).rows[0].total, 0, "Database must have no existing workspaces.");
    const email = workspaceId + "@example.test";
    actor = Number((await pool.query(
      "INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'IIS observation fixture','unused','local',true) RETURNING id",
      [email],
    )).rows[0].id);
    await pool.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'IIS observation fixture',$2,'oss')", [workspaceId, actor]);
    workspaceCreated = true;
    const fixtureAgent = async () => {
      const agentId = "observation-" + randomUUID();
      const credentialHash = randomBytes(32).toString("hex");
      const agentRow = (await pool.query(
        "INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,platform,last_seen_at,declared_capabilities,capabilities_updated_at,declared_target_selectors) " +
        "VALUES($1,$2,'IIS observation fixture','0.20.0','1.0.0',$3,$4,'active','win32',NOW(),$5::jsonb,NOW(),$6::jsonb) RETURNING id",
        [workspaceId, agentId, "ttagent_" + randomBytes(8).toString("hex"), credentialHash,
          JSON.stringify(["iis-explicit-ip-v1", "windows-store-iis-consumers-v1"]), JSON.stringify([selector])],
      )).rows[0];
      return bindAuthenticatedAgent({ id: agentRow.id, workspaceId, agentId, hostname: "iis-fixture.example.test" }, credentialHash);
    };
    const agent = await fixtureAgent();
    const otherAgent = await fixtureAgent();
    const observed = await persistAgentDiscoveryEvidenceBatch({ dbPool: pool, agent, envelope: { sequence: 1 }, evidenceItems: [receipt.evidenceItem] });
    assert.equal(observed.evidenceCount, 1);
    assert.equal(observed.duplicateCount, 0);
    const { targetId, managedCertificateId, certificateInstanceId } = observed.items[0];
    assert.ok(targetId && managedCertificateId && certificateInstanceId);
    const recorded = (await pool.query(
      "SELECT ct.location_kind, ct.windows_port, ct.windows_site, ct.windows_sni_host, ct.public_metadata, ci.presence_state, ci.observed_fingerprint_sha256 " +
      "FROM certificate_targets ct JOIN certificate_instances ci ON ci.workspace_id=ct.workspace_id AND ci.target_id=ct.id " +
      "WHERE ct.workspace_id=$1 AND ct.id=$2 AND ci.id=$3",
      [workspaceId, targetId, certificateInstanceId],
    )).rows[0];
    assert.equal(recorded.location_kind, "iis_binding");
    assert.equal(recorded.windows_port, receipt.port);
    assert.equal(recorded.windows_site, receipt.siteName);
    assert.equal(recorded.windows_sni_host, null);
    assert.equal(recorded.public_metadata.boundAddress, receipt.boundAddress);
    assert.equal(recorded.public_metadata.agentId, agent.agentId);
    assert.equal(recorded.public_metadata.observationOnly, true);
    assert.equal(recorded.presence_state, "confirmed_present");
    assert.equal(recorded.observed_fingerprint_sha256, receipt.fingerprintSha256);
    const topologyInput = { db: pool, workspaceId, certificateId: managedCertificateId, deployedAgentId: agent.id };
    const topology = await loadWindowsRenewalTopology(topologyInput);
    assert.equal(topology.assignedAgentId, agent.id);
    assert.equal(topology.target.reference, selector);
    assert.deepEqual(topology.target.binding, { site: receipt.siteName, port: receipt.port, sniHost: null, address: receipt.boundAddress });
    assert.equal(await loadWindowsRenewalTopology({ ...topologyInput, deployedAgentId: otherAgent.id }), null);

    const profileId = (await pool.query(
      "INSERT INTO certificate_profiles(workspace_id,name,public_metadata) VALUES($1,'IIS fixture Store owner',$2::jsonb) RETURNING id",
      [workspaceId, JSON.stringify({ renewalProfile: { target: { type: "windows-cert-store", store: "My", reference: selector } } })],
    )).rows[0].id;
    const ownerId = (await pool.query(
      "INSERT INTO managed_certificates(workspace_id,name,source,source_ref,fingerprint_sha256,common_name,status,profile_id,key_mode,deployed_agent_id) " +
      "VALUES($1,'IIS fixture Store owner','agent_windows',$2,$3,$4,'discovered',$5,'os-store-managed',$6) RETURNING id",
      [workspaceId, "windows_store/" + randomUUID(), receipt.fingerprintSha256, selector, profileId, agent.id],
    )).rows[0].id;
    const period = (await pool.query(
      "UPDATE certops_management_periods SET renewal_profile_id=$3,automation_enabled=true " +
      "WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL RETURNING id,current_identity_id",
      [workspaceId, ownerId, profileId],
    )).rows[0];
    assert.ok(period?.id && period.current_identity_id);

    const snapshot = () => snapshotWindowsIisConsumers({ client: pool, workspaceId, certificateId: ownerId, agentId: agent.id });
    const counts = async () => (await pool.query(
      "SELECT (SELECT count(*)::int FROM certops_windows_iis_renewal_consumers WHERE workspace_id=$1) AS consumers, " +
      "(SELECT count(*)::int FROM certops_windows_store_renewal_owners WHERE workspace_id=$1) AS owners, " +
      "(SELECT count(*)::int FROM certificate_jobs WHERE workspace_id=$1) AS jobs",
      [workspaceId],
    )).rows[0];
    const before = await counts();
    const snapshotBefore = await snapshot();
    assert.deepEqual(before, { consumers: 0, owners: 0, jobs: 0 });
    assert.deepEqual(snapshotBefore, []);
    await assert.rejects(setWindowsIisConsumer({
      workspaceId, periodId: period.id, targetId, enabled: true, actorUserId: actor, dbPool: pool,
    }), { code: "CERTOPS_WINDOWS_CONSENT_REFUSED", statusCode: 409, message: "The IIS binding is not confirmed on the Store agent." });
    await assert.rejects(assertIndependentIisTarget({ client: pool, workspaceId, agentId: agent.id, target: topology.target }), {
      code: "CERTOPS_WINDOWS_CONSENT_REFUSED",
      message: "Renewal is managed by the Windows Store registration. Update the Store certificate instead.",
    });
    assert.deepEqual(await counts(), before);
    assert.deepEqual(await snapshot(), snapshotBefore);
  } finally {
    try {
      if (workspaceCreated) {
        await pool.query("DELETE FROM certops_discovered_consumers WHERE workspace_id=$1", [workspaceId]);
        const removed = await pool.query("DELETE FROM workspaces WHERE id=$1", [workspaceId]);
        assert.equal(removed.rowCount, 1, "Fixture workspace cleanup failed.");
      }
      if (actor) {
        const removed = await pool.query("DELETE FROM users WHERE id=$1", [actor]);
        assert.equal(removed.rowCount, 1, "Fixture actor cleanup failed.");
      }
    } finally {
      await pool.end();
    }
  }
  console.log(JSON.stringify({
    candidateSha, evidenceSource: smoke ? "synthetic-smoke-fixture" : "provided-probe-receipt",
    receiptSha256: createHash("sha256").update(raw).digest("hex"),
    observationOnly: true, exactOwnerSelector: true, unrelatedOwnerAbsent: true,
    consentDenied: true, independentRenewalDenied: true, consentAndSnapshotUnchanged: true,
  }));
});
