"use strict";

const assert = require("node:assert/strict");
const { randomUUID, createHash, X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { Client, Pool } = require("pg");
const { migrations } = require("../../apps/api/migrations/migrate");
const { persistAgentDiscoveryEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
const { listCertificateIdentities } = require("../../apps/api/services/certops/certificateIdentity");
const { listManagedCertificates } = require("../../apps/api/services/certops/inventory");
const { listRevocationOrigins } = require("../../apps/api/services/certops/revocationOrigins");
const { validateObservedRevocation } = require("../../packages/agent/src/revocation/config");

const pem = readFileSync(join(__dirname, "../fixtures/certops-public-observation.txt"), "utf8");
const certificate = new X509Certificate(pem);
const fingerprint = certificate.fingerprint256.replaceAll(":", "").toLowerCase();
const connection = {
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || "tokentimer",
  password: process.env.DB_PASSWORD || "password",
};
const database = `certops_revocation_origins_${process.pid}_${Date.now()}`;
const ORIGIN = "http://crl.internal.example";

const address = (over = {}) => JSON.stringify({ u: `${over.o || ORIGIN}/ca.crl`, o: ORIGIN, k: "crl", s: "leaf", c: "Example Issuing CA", a: "not_approved", r: "origin_not_allowed", ...over });
let revision = 0;
const report = (state, { reason, origins = 0, addresses = [address()], total = addresses.length } = {}) => [
  ...(["disabled", "not_configured"].includes(state)
    ? [["observedRevocationState", state]]
    : [["observedRevocationVerdict", state], ["observedChainStatus", "valid"], ["observedRevocationCheckedAt", new Date(Date.now() - 1000).toISOString()],
      ...(state === "unknown" ? [] : [["observedRevocationValidUntil", new Date(Date.now() + 3600000).toISOString()]])]),
  ["observedRevocationRevision", String(++revision)],
  ...(reason ? [["observedRevocationReason", reason]] : []),
  ["observedRevocationPolicy", JSON.stringify({ v: 1, origins, ...(total === null ? {} : { endpoints: total }) })],
  ...addresses.map((value, index) => [`observedRevocationEndpoint${index + 1}`, value]),
].map(([name, value]) => ({ name, value }));

describe("Revocation origins on real PostgreSQL", function () {
  this.timeout(120000);
  let db, userId;
  before(async () => {
    const admin = new Client({ ...connection, database: process.env.DB_NAME || "tokentimer" });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${database}`);
    await admin.end();
    db = new Pool({ ...connection, database });
    for (const migration of migrations) await db.query(migration.sql);
    userId = (await db.query(`INSERT INTO users(email,email_original,display_name,password_hash,auth_method)
      VALUES('revocation-origins@example.test','revocation-origins@example.test','Revocation Test','x','local') RETURNING id`)).rows[0].id;
  });
  after(async () => {
    if (db) await db.end();
    const admin = new Client({ ...connection, database: process.env.DB_NAME || "tokentimer" });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
    await admin.end();
  });
  async function workspace(limit) {
    return (await db.query(`INSERT INTO workspaces(id,name,plan,created_by,certops_managed_identity_limit)
      VALUES(gen_random_uuid(),'Revocation origins test','oss',$1,$2) RETURNING id`, [userId, limit])).rows[0].id;
  }
  async function agent(workspaceId, agentId = `revocation-${randomUUID()}`) {
    const secret = `${workspaceId}/${agentId}`;
    const row = (await db.query(`INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
      VALUES($1,$2,'test','1.0.0',$3,$4) RETURNING id`,
    [workspaceId, agentId, `ttagent_${randomUUID().replaceAll("-", "").slice(0, 16)}`,
      createHash("sha256").update(secret).digest("hex")])).rows[0];
    let sequence = 0;
    const principal = bindAuthenticatedCredential({ id: row.id, workspaceId, agentId, hostname: "revocation.example.test" }, secret);
    return { agentId, send: (metadata, filePath = "/etc/ssl/site.pem") => persistAgentDiscoveryEvidenceBatch({ dbPool: db, agent: principal, envelope: { sequence: ++sequence }, evidenceItems: [{
      evidenceId: randomUUID(), eventType: "certificate.observed", observedAt: new Date().toISOString(), fingerprintSha256: fingerprint,
      metadata: [["filePath", filePath], ["certificatePem", pem], ["subject", certificate.subject], ["issuer", certificate.issuer],
        ["notBefore", new Date(certificate.validFrom).toISOString()], ["notAfter", new Date(certificate.validTo).toISOString()]]
        .map(([name, value]) => ({ name, value })).concat(metadata),
    }] }) };
  }
  const origins = (workspaceId, fingerprintSha256) => listRevocationOrigins({ client: db, workspaceId, fingerprintSha256 });

  // A managed certificate has an instance; a quota-blocked one only a slot row.
  for (const label of ["managed", "unmanaged"]) {
    it("follows origin discovery, approval, removal, and deactivation for " + label + " certificates", async () => {
      const workspaceId = await workspace(label === "managed" ? 5 : 0), { agentId, send } = await agent(workspaceId);
      const read = async () => {
        const { items } = await origins(workspaceId, fingerprint);
        assert.deepEqual(items.map((item) => item.agentId), [agentId]);
        const identity = (await listCertificateIdentities({ client: db, workspaceId, limit: 1 })).items[0];
        return { agent: items[0], revocation: identity.observedRevocation };
      };
      await send(report("not_configured"));
      let seen = await read();
      assert.equal(seen.agent.monitoring, "not_configured");
      assert.equal(seen.agent.approvedOriginCount, 0);
      assert.equal(seen.agent.reportsAddresses, true);
      assert.deepEqual(seen.agent.origins.map(({ lastSeenAt, ...rest }) => (assert.ok(lastSeenAt), rest)), [{ origin: ORIGIN, approval: "not_approved", kinds: ["crl"],
        certificateAuthorities: ["Example Issuing CA"], outcomes: ["origin_not_allowed"], certificateCount: 1, usedByCertificate: true }]);
      assert.deepEqual(seen.agent.certificateEndpoints, [{ url: `${ORIGIN}/ca.crl`, origin: ORIGIN, kind: "crl", source: "leaf", ca: "Example Issuing CA", approval: "not_approved", outcome: "origin_not_allowed" }]);
      assert.equal(seen.revocation.reasonCode, "origins_not_configured");

      await send(report("good", { origins: 1, addresses: [address({ a: "approved", r: "answered" })] }));
      seen = await read();
      assert.equal(seen.agent.monitoring, "enabled");
      assert.equal(seen.agent.origins[0].approval, "approved");
      assert.equal(seen.revocation.verdict, "good");
      assert.equal("reasonCode" in seen.revocation, false);

      // Removing the origin replaces the good result as the current answer.
      await send(report("unknown", { reason: "origin_not_allowed", origins: 1 }));
      seen = await read();
      assert.equal(seen.agent.origins[0].approval, "not_approved");
      assert.equal(seen.revocation.verdict, "unknown");
      assert.equal(seen.revocation.reasonCode, "origin_not_allowed");
      assert.equal(seen.revocation.lastVerified.verdict, "good");

      await send(report("disabled", { origins: 1, addresses: [address({ a: "approved", r: "not_contacted" })] }));
      seen = await read();
      assert.equal(seen.agent.monitoring, "disabled");
      assert.equal(seen.revocation.reasonCode, "monitoring_disabled");
    });
  }

  for (const quotaLabel of ["5", "0"]) {
    it("keeps a verified revocation and refreshes policy on a newer unverified good scan, quota " + quotaLabel, async () => {
      const workspaceId = await workspace(Number(quotaLabel)), { send } = await agent(workspaceId);
      await send(report("revoked", { origins: 1, addresses: [address({ a: "approved", r: "answered" })] }));
      const next = report("good", { origins: 0, addresses: [address()] });
      next.find(item => item.name === "observedRevocationCheckedAt").value = new Date(Date.now() + 120000).toISOString();
      await send(next);
      const status = (await listCertificateIdentities({ client: db, workspaceId, limit: 1 })).items[0].observedRevocation;
      assert.equal(status.verdict, "revoked");
      const { items } = await origins(workspaceId, fingerprint);
      assert.equal(items[0].approvedOriginCount, 0);
      assert.equal(items[0].origins[0].approval, "not_approved");
      assert.equal(items[0].certificateEndpoints[0].approval, "not_approved");
    });
  }

  it("never exposes responder addresses through certificate reads or stored evidence", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId);
    await send(report("good", { origins: 1, addresses: [address({ a: "approved", r: "answered" })] }));
    await send(report("unknown", { reason: "responder_unreachable", origins: 1, addresses: [address({ a: "approved", r: "responder_unreachable" })] }));
    const reads = JSON.stringify([
      await listCertificateIdentities({ client: db, workspaceId, limit: 5 }),
      await listManagedCertificates({ client: db, workspaceId }),
    ]);
    assert.ok(reads.includes("responder_unreachable"));
    assert.ok(!reads.includes("crl.internal.example") && !reads.includes("diagnostics"));
    const { rows } = await db.query("SELECT metadata FROM certificate_evidence WHERE workspace_id=$1", [workspaceId]);
    assert.equal(rows.length, 2);
    assert.ok(!JSON.stringify(rows).includes("crl.internal.example"));
    assert.ok(rows.some(({ metadata }) => metadata.observedRevocationReason === "responder_unreachable"));
  });

  it("lists internal hosts with an underscore or a final dot", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId), hosts = ["http://pki.corp.example.", "http://pki_srv.corp"];
    await send(report("not_configured", { addresses: hosts.map((o) => address({ u: `${o}/ca.crl`, o })) }));
    assert.deepEqual((await origins(workspaceId)).items[0].origins.map(({ origin }) => origin), hosts);
  });

  it("never offers an origin that the agent configuration refuses", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId);
    const refused = ["http://pki.example:99999", "http://pki.corp.300", "http://[::1::2]"], accepted = ["http://[2001:db8::1]:8080", "http://pki.example:8080"];
    await send(report("not_configured", { addresses: [...refused, ...accepted].map((o) => address({ u: `${o}/ca.crl`, o })) }));
    const { items: [item] } = await origins(workspaceId, fingerprint);
    assert.deepEqual(item.origins.map(({ origin }) => origin), accepted);
    const allow = (allowedOrigins) => validateObservedRevocation({ enabled: true, allowedOrigins });
    assert.deepEqual(allow(accepted).allowedOrigins, accepted);
    for (const origin of refused) assert.throws(() => allow([origin]), /invalid origin/);
    // The address stays visible, as one that cannot be checked.
    assert.deepEqual(item.certificateEndpoints.map(({ url, origin, approval, outcome }) => [url, origin, approval, outcome]), [
      ...refused.map((o) => [`${o}/ca.crl`, null, "unsupported", "unsupported_format"]),
      ...accepted.map((o) => [`${o}/ca.crl`, o, "not_approved", "origin_not_allowed"])]);
  });

  it("keeps older agents, other workspaces, and agents that differ apart", async () => {
    const workspaceId = await workspace(5), older = await agent(workspaceId), current = await agent(workspaceId);
    await older.send([["observedRevocationVerdict", "unknown"], ["observedChainStatus", "valid"], ["observedRevocationCheckedAt", new Date().toISOString()]].map(([name, value]) => ({ name, value })));
    await current.send(report("not_configured"));
    const { items, truncated } = await origins(workspaceId);
    assert.equal(truncated, false);
    const [old, recent] = [older, current].map(({ agentId }) => items.find((item) => item.agentId === agentId));
    assert.deepEqual([old.reportsAddresses, old.approvedOriginCount, old.origins, old.monitoring], [false, null, [], "enabled"]);
    assert.equal(recent.origins.length, 1);
    assert.equal("usedByCertificate" in recent.origins[0], false);
    assert.equal("certificateEndpoints" in recent, false);
    assert.deepEqual((await origins(await workspace(5))).items, []);
    assert.deepEqual((await origins(workspaceId, "0".repeat(64))).items, []);
    await db.query("UPDATE certops_agents SET status='retired', retired_at=NOW() WHERE agent_id=$1", [current.agentId]);
    assert.deepEqual((await origins(workspaceId)).items.map((item) => item.agentId), [older.agentId]);
  });

  it("never shows an approval that only a replaced certificate file remembers", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId), renewed = "http://new.internal.example";
    await send(report("unknown", { reason: "responder_unreachable", origins: 1, addresses: [address({ a: "approved", r: "responder_unreachable" })] }), "/etc/ssl/old.pem");
    await send(report("not_configured", { addresses: [address({ u: `${renewed}/ca.crl`, o: renewed })] }), "/etc/ssl/new.pem");
    const { items: [item] } = await origins(workspaceId, fingerprint);
    assert.equal(item.approvedOriginCount, 0);
    assert.deepEqual(item.origins.map(({ origin, approval }) => [origin, approval]), [[renewed, "not_approved"]]);
  });

  // A limit of 5 stores a certificate instance and 0 only a slot row. The later
  // report would win if the workspace were not part of the selection.
  for (const label of ["a slot row", "an instance"]) {
    it("keeps two workspaces apart when their agents share an identifier, later report in " + label, async () => {
      const limits = label === "a slot row" ? [5, 0] : [0, 5];
      const [first, second] = [await workspace(limits[0]), await workspace(limits[1])], other = "http://other.internal.example";
      const one = await agent(first), two = await agent(second, one.agentId);
      await one.send(report("not_configured"));
      await two.send(report("unknown", { reason: "responder_unreachable", origins: 3, addresses: [address({ u: `${other}/ca.crl`, o: other, a: "approved", r: "responder_unreachable" })] }));
      for (const [workspaceId, origin, count] of [[first, ORIGIN, 0], [second, other, 3]]) {
        const { items } = await origins(workspaceId, fingerprint);
        assert.deepEqual(items.map((item) => [item.approvedOriginCount, item.origins.map((entry) => entry.origin), item.certificateEndpoints.map((entry) => entry.origin)]), [[count, [origin], [origin]]]);
      }
    });
  }

  it("drops the approval of a replaced file when the allowlist keeps its size", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId), renewed = "http://new.internal.example";
    await send(report("good", { origins: 1, addresses: [address({ a: "approved", r: "answered" })] }), "/etc/ssl/old.pem");
    await send(report("good", { origins: 1, addresses: [address({ u: `${renewed}/ca.crl`, o: renewed, a: "approved", r: "answered" })] }), "/etc/ssl/new.pem");
    const { items: [item] } = await origins(workspaceId, fingerprint);
    assert.deepEqual(item.origins.map(({ origin, approval }) => [origin, approval]), [[renewed, "approved"]]);
  });

  it("drops the approvals of a certificate store that is no longer scanned", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId), renewed = "http://new.internal.example";
    await send(report("good", { origins: 2, addresses: [address({ a: "approved", r: "answered" })] }), "/etc/ssl/old.pem");
    await db.query("UPDATE certificate_instances SET source='agent_windows' WHERE workspace_id=$1", [workspaceId]);
    await db.query("UPDATE certops_slot_observations SET source='agent_windows' WHERE workspace_id=$1", [workspaceId]);
    const read = async () => (await origins(workspaceId, fingerprint)).items[0].origins.map(({ origin, approval }) => [origin, approval]);
    // The same allowlist size keeps the result of a source that had nothing new to report.
    await send(report("good", { origins: 2, addresses: [address({ u: `${renewed}/ca.crl`, o: renewed, a: "approved", r: "answered" })] }), "/etc/ssl/new.pem");
    assert.deepEqual(await read(), [[ORIGIN, "approved"], [renewed, "approved"]]);
    await send(report("good", { origins: 1, addresses: [address({ u: `${renewed}/ca.crl`, o: renewed, a: "approved", r: "answered" })] }), "/etc/ssl/new.pem");
    assert.deepEqual(await read(), [[renewed, "approved"]]);
  });


  for (const quotaLabel of ["5", "0"]) {
    it("discards conflicting approvals from a silent source with an unchanged count, quota " + quotaLabel, async () => {
      const workspaceId = await workspace(Number(quotaLabel)), { send } = await agent(workspaceId);
      const next = "http://new.internal.example", replaced = "0".repeat(64);
      await send(report("good", { origins: 1, addresses: [address({ a: "approved", r: "answered" })] }), "/etc/ssl/old.pem");
      await db.query("UPDATE certificate_instances SET source='agent_windows', observed_fingerprint_sha256=$2 WHERE workspace_id=$1", [workspaceId, replaced]);
      await db.query("UPDATE certops_slot_observations SET source='agent_windows', fingerprint_sha256=$2 WHERE workspace_id=$1", [workspaceId, replaced]);
      await send(report("good", { origins: 1, addresses: [address({ o: next, a: "approved", r: "answered" })] }), "/etc/ssl/new.pem");
      const { items: [item] } = await origins(workspaceId, replaced);
      assert.deepEqual(item.origins.map(({ origin, approval }) => [origin, approval]), [[next, "approved"]]);
      assert.deepEqual(item.certificateEndpoints, []);
    });
  }

  it("never describes a certificate with an approval from a past scan", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId), replaced = "0".repeat(64);
    await send(report("unknown", { reason: "responder_unreachable", origins: 1, addresses: [address({ a: "approved", r: "responder_unreachable" })] }), "/etc/ssl/old.pem");
    await db.query("UPDATE certificate_instances SET observed_fingerprint_sha256=$2 WHERE workspace_id=$1", [workspaceId, replaced]);
    await db.query("UPDATE certops_slot_observations SET fingerprint_sha256=$2 WHERE workspace_id=$1", [workspaceId, replaced]);
    const read = async () => (await origins(workspaceId, replaced)).items[0];
    assert.equal((await read()).certificateEndpoints[0].approval, "approved");
    await send(report("not_configured"), "/etc/ssl/new.pem");
    const past = await read();
    assert.deepEqual([past.approvedOriginCount, past.certificateEndpoints, past.certificateEndpointCount], [0, [], null]);
    assert.deepEqual(past.origins.map(({ origin, approval, usedByCertificate }) => [origin, approval, usedByCertificate]), [[ORIGIN, "not_approved", false]]);
  });

  it("separates addresses that are not known from no address", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId);
    const read = async () => (await origins(workspaceId, fingerprint)).items[0];
    await send(report("unknown", { reason: "verification_failed", origins: 2, addresses: [], total: null }));
    const failed = await read();
    assert.deepEqual([failed.reportsAddresses, failed.approvedOriginCount, failed.certificateEndpointCount], [false, 2, null]);
    await send(report("unknown", { reason: "no_endpoint_published", origins: 2, addresses: [] }));
    const none = await read();
    assert.deepEqual([none.reportsAddresses, none.approvedOriginCount, none.certificateEndpointCount], [true, 2, 0]);
  });

  it("ignores hostile addresses without losing the observation", async () => {
    const workspaceId = await workspace(5), { send } = await agent(workspaceId);
    await send(report("unknown", { reason: "<script>", origins: 1, addresses: [
      address({ o: "javascript:alert(1)" }), address({ o: "http://user@pki.example" }), address({ c: "Trusted\u202eCA" }), "{not json", address({ k: "ldap" }), address({ c: `${"a".repeat(127)}\ud83d` }),
      address({ u: "ldap:///CN=CA", o: "", a: "unsupported", r: "unsupported_format" }), address(),
    ] }));
    const { items: [item] } = await origins(workspaceId, fingerprint);
    assert.deepEqual(item.origins.map(({ origin }) => origin), [ORIGIN]);
    assert.deepEqual(item.certificateEndpoints.map(({ approval, ca }) => [approval, ca]), [["not_approved", null], ["not_approved", null], ["unsupported", "Example Issuing CA"], ["not_approved", "Example Issuing CA"]]);
    const identity = (await listCertificateIdentities({ client: db, workspaceId, limit: 1 })).items[0];
    assert.equal(identity.observedRevocation.verdict, "unknown");
    assert.equal(identity.observedRevocation.reasonCode, "reason_not_reported");
  });
});
