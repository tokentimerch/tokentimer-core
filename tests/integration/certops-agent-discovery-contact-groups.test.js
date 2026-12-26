"use strict";

const assert = require("node:assert/strict");
const { createHash, randomUUID } = require("node:crypto");
const { Client, Pool } = require("pg");
const { migrations } = require("../../apps/api/migrations/migrate");
const { persistAgentDiscoveryEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
const { importPublicCertificates } = require("../../apps/api/services/certops/inventory");
const { replaceAssetContactGroups } = require("../../apps/api/src/shared/replaceAssetContactGroups");

const connection = {
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || "tokentimer",
  password: process.env.DB_PASSWORD || "password",
};
const database = `certops_discovery_groups_${process.pid}_${Date.now()}`;
const newFingerprint = () => createHash("sha256").update(randomUUID()).digest("hex");

describe("Contact groups of agent-discovered certificates on real PostgreSQL", function () {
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
      VALUES('discovery-groups@example.test','discovery-groups@example.test','Discovery groups','x','local') RETURNING id`)).rows[0].id;
  });
  after(async () => {
    if (db) await db.end();
    const admin = new Client({ ...connection, database: process.env.DB_NAME || "tokentimer" });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
    await admin.end();
  });

  async function workspace({ groups = ["alpha", "beta", "fallback"], limit = 100 } = {}) {
    const id = (await db.query(`INSERT INTO workspaces(id,name,plan,created_by,certops_managed_identity_limit)
      VALUES(gen_random_uuid(),'Discovery groups','oss',$1,$2) RETURNING id`, [userId, limit])).rows[0].id;
    // Every group can alert somebody unless a test says otherwise.
    await db.query(`INSERT INTO workspace_settings(workspace_id,contact_groups,default_contact_group_id,webhook_urls)
      VALUES($1,$2::jsonb,'fallback',$3::jsonb)
      ON CONFLICT (workspace_id) DO UPDATE SET contact_groups=EXCLUDED.contact_groups,
        default_contact_group_id=EXCLUDED.default_contact_group_id, webhook_urls=EXCLUDED.webhook_urls`,
    [id, JSON.stringify(groups.map((group) => ({ id: group, name: group, webhook_names: ["On call"] }))),
      JSON.stringify([{ name: "On call", kind: "generic", url: "https://hooks.example.test/on-call" }])]);
    return id;
  }
  async function assignAgent(principal, ids) {
    await replaceAssetContactGroups({ client: db, kind: "agent", assetId: principal.id,
      workspaceId: principal.workspaceId, ids });
  }
  async function agent(workspaceId, ids = []) {
    const agentId = `discovery-${randomUUID()}`;
    const { id } = (await db.query(`INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
      VALUES($1,$2,'test','1.0.0',$3,$4) RETURNING id`,
    [workspaceId, agentId, `ttagent_${randomUUID().replaceAll("-", "").slice(0, 16)}`,
      createHash("sha256").update(agentId).digest("hex")])).rows[0];
    const principal = bindAuthenticatedCredential(
      { id, workspaceId, agentId, hostname: "linux.example.test" }, agentId);
    await assignAgent(principal, ids);
    return principal;
  }
  function observation(filePath, { fingerprintSha256 = newFingerprint(), extra = [], windows = false } = {}) {
    const name = `${fingerprintSha256.slice(0, 12)}.example.test`;
    return {
      evidenceId: randomUUID(), eventType: "certificate.observed", fingerprintSha256,
      observedAt: new Date(Date.now() - 60000).toISOString(),
      metadata: [
        ...(windows
          ? [{ name: "locationKind", value: "windows_store" }, { name: "locationSlot", value: "LocalMachine/My/app" },
            { name: "storeLocation", value: "LocalMachine" }, { name: "storeName", value: "My" },
            { name: "thumbprint", value: "AB".repeat(20) }, { name: "keyPresent", value: true }]
          : [{ name: "filePath", value: filePath }]),
        { name: "subject", value: `CN=${name}` },
        { name: "issuer", value: "CN=Discovery CA" },
        { name: "subjectAltNames", value: [name] },
        { name: "notAfter", value: new Date(Date.now() + 30 * 86400000).toISOString() },
        ...extra,
      ],
    };
  }
  let sequence = 0;
  const send = (principal, ...items) => persistAgentDiscoveryEvidenceBatch({ dbPool: db, agent: principal,
    envelope: { sequence: ++sequence }, evidenceItems: items });

  // One entry per token: the join rows route alerts, the column is their legacy mirror.
  async function routing(workspaceId) {
    return (await db.query(`SELECT t.id, t.contact_group_id AS legacy,
        ARRAY(SELECT g.contact_group_id FROM token_contact_groups g
               WHERE g.token_id=t.id AND g.workspace_id=t.workspace_id
               ORDER BY g.contact_group_id COLLATE "C") AS groups
      FROM tokens t WHERE t.workspace_id=$1 ORDER BY t.id`, [workspaceId])).rows;
  }
  const groupsOf = async (workspaceId) => (await routing(workspaceId)).map(({ groups, legacy }) => ({ groups, legacy }));
  async function waitUntilBlocked(applicationName) {
    for (let attempt = 0; attempt < 500; attempt++) {
      const { rows } = await db.query(`SELECT 1 FROM pg_stat_activity
        WHERE application_name=$1 AND cardinality(pg_blocking_pids(pid)) > 0`, [applicationName]);
      if (rows.length) return;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.fail(`${applicationName} never waited for a lock`);
  }

  it("gives a first discovery every group of its agent, on Linux files and Windows stores", async () => {
    const workspaceId = await workspace();
    const principal = await agent(workspaceId, ["beta", "alpha"]);
    await send(principal, observation("/etc/ssl/one.pem"), observation(null, { windows: true }));
    const expected = { groups: ["alpha", "beta"], legacy: "alpha" };
    assert.deepEqual(await groupsOf(workspaceId), [expected, expected]);
  });

  it("keeps the workspace default for an agent without groups or without any current group", async () => {
    const workspaceId = await workspace();
    await send(await agent(workspaceId), observation("/etc/ssl/none.pem"));
    await send(await agent(workspaceId, ["deleted"]), observation("/etc/ssl/deleted.pem"));
    const useDefault = { groups: [], legacy: null };
    assert.deepEqual(await groupsOf(workspaceId), [useDefault, useDefault]);
  });

  it("leaves out only the deleted groups when the agent still has a current one", async () => {
    const workspaceId = await workspace();
    await send(await agent(workspaceId, ["aaa-deleted", "beta"]), observation("/etc/ssl/mixed.pem"));
    assert.deepEqual(await groupsOf(workspaceId), [{ groups: ["beta"], legacy: "beta" }]);
  });

  it("leaves out the groups that have no recipient left", async () => {
    const workspaceId = await workspace(), other = await workspace();
    const contact = async (owner, name, { email, phone } = {}) => (await db.query(`INSERT INTO workspace_contacts
        (workspace_id,first_name,last_name,phone_e164,details) VALUES($1,$2,'On call',$3,$4::jsonb) RETURNING id`,
    [owner, name, phone || null, JSON.stringify(email ? { email } : {})])).rows[0].id;
    const reachable = await contact(workspaceId, "Reachable", { email: "reachable@example.test" });
    const phone = await contact(workspaceId, "Phone", { phone: "+41790000000" });
    const noAddress = await contact(workspaceId, "No address");
    const foreign = await contact(other, "Foreign", { email: "foreign@example.test" });
    const cases = [
      ["email", { email_contact_ids: [reachable] }, true],
      ["one-of-two", { email_contact_ids: [randomUUID(), reachable] }, true],
      ["whatsapp", { whatsapp_contact_ids: [phone] }, true],
      ["webhook", { webhook_names: [" On call "] }, true],
      ["legacy-webhook", { webhook_name: "On call" }, true],
      ["nothing", {}, false],
      ["emptied", { email_contact_ids: [], whatsapp_contact_ids: [], webhook_names: [] }, false],
      ["deleted-contact", { email_contact_ids: [randomUUID()] }, false],
      ["invalid-contact", { email_contact_ids: ["not-a-uuid"] }, false],
      ["no-address", { email_contact_ids: [noAddress], whatsapp_contact_ids: [noAddress] }, false],
      ["email-without-phone", { whatsapp_contact_ids: [reachable] }, false],
      ["other-workspace", { email_contact_ids: [foreign] }, false],
      ["deleted-webhook", { webhook_names: ["Removed"] }, false],
    ];
    await db.query("UPDATE workspace_settings SET contact_groups=$2::jsonb WHERE workspace_id=$1",
      [workspaceId, JSON.stringify([...cases.map(([id, recipients]) => ({ id, name: id, ...recipients })), { id: "fallback" }])]);
    for (const [id, , kept] of cases) {
      const before = (await routing(workspaceId)).length;
      await send(await agent(workspaceId, [id]), observation(`/etc/ssl/${id}.pem`));
      const added = (await routing(workspaceId)).slice(before);
      assert.deepEqual(added.map(({ groups }) => groups), [kept ? [id] : []], id);
    }
  });

  it("never uses a group that exists only in another workspace", async () => {
    const other = await workspace({ groups: ["other-team"] });
    const workspaceId = await workspace();
    await send(await agent(workspaceId, ["other-team"]), observation("/etc/ssl/foreign.pem"));
    assert.deepEqual(await groupsOf(workspaceId), [{ groups: [], legacy: null }]);
    assert.deepEqual(await routing(other), []);
  });

  it("ignores groups, workspace and agent identity sent in the observation", async () => {
    const workspaceId = await workspace();
    const other = await agent(workspaceId, ["beta"]);
    const principal = await agent(workspaceId, ["alpha"]);
    await send(principal, observation("/etc/ssl/spoofed.pem", { extra: [
      { name: "contactGroupIds", value: ["beta"] }, { name: "contact_group_id", value: "beta" },
      { name: "contactGroupsFromAgentRowId", value: other.id }, { name: "agentRowId", value: other.id },
      { name: "agentId", value: other.agentId }, { name: "workspaceId", value: randomUUID() },
    ] }));
    assert.deepEqual(await groupsOf(workspaceId), [{ groups: ["alpha"], legacy: "alpha" }]);
  });

  it("keeps the routing of a known certificate when its agent changes groups, rotates it or reports it late", async () => {
    const workspaceId = await workspace();
    const principal = await agent(workspaceId, ["alpha"]);
    const fingerprintSha256 = newFingerprint();
    await send(principal, observation("/etc/ssl/app.pem", { fingerprintSha256 }));
    const initial = await routing(workspaceId);
    await assignAgent(principal, ["beta"]);
    await send(principal, observation("/etc/ssl/app.pem", { fingerprintSha256 }));
    await send(principal, observation("/etc/ssl/app.pem"));
    await send(principal, { ...observation("/etc/ssl/app.pem"), observedAt: new Date(Date.now() - 86400000).toISOString() });
    assert.deepEqual(await routing(workspaceId), initial);
    // The new groups only apply to the next new certificate.
    await send(principal, observation("/etc/ssl/next.pem"));
    assert.deepEqual((await groupsOf(workspaceId))[1], { groups: ["beta"], legacy: "beta" });
  });

  it("keeps an operator's choice, including a return to the workspace default", async () => {
    const workspaceId = await workspace();
    const principal = await agent(workspaceId, ["alpha"]);
    const items = ["/etc/ssl/chosen.pem", "/etc/ssl/default.pem"].map((file) => observation(file));
    await send(principal, ...items);
    const [chosen, reset] = await routing(workspaceId);
    await replaceAssetContactGroups({ client: db, kind: "token", assetId: chosen.id, workspaceId, ids: ["beta"] });
    await replaceAssetContactGroups({ client: db, kind: "token", assetId: reset.id, workspaceId, ids: [] });
    await send(principal, ...items.map((item) => ({ ...item, evidenceId: randomUUID() })));
    assert.deepEqual(await groupsOf(workspaceId), [{ groups: ["beta"], legacy: "beta" }, { groups: [], legacy: null }]);
  });

  it("does not route a manual import, nor reroute it when an agent then finds the certificate", async () => {
    const { readFileSync } = require("node:fs");
    const { join } = require("node:path");
    const { X509Certificate } = require("node:crypto");
    const certificatePem = readFileSync(join(__dirname, "../fixtures/certops-public-observation.txt"), "utf8");
    const certificate = new X509Certificate(certificatePem);
    const workspaceId = await workspace();
    await importPublicCertificates({ client: db, workspaceId, certificatePem, source: "import", createdBy: userId });
    const imported = await routing(workspaceId);
    assert.deepEqual(imported.map(({ groups }) => groups), [[]]);
    await send(await agent(workspaceId, ["alpha"]), {
      evidenceId: randomUUID(), eventType: "certificate.observed", observedAt: new Date().toISOString(),
      fingerprintSha256: certificate.fingerprint256.replaceAll(":", "").toLowerCase(),
      metadata: [{ name: "filePath", value: "/etc/ssl/imported.pem" }, { name: "certificatePem", value: certificatePem }],
    });
    assert.deepEqual(await routing(workspaceId), imported);
  });

  it("keeps the first admitted routing when two agents report one certificate at the same time", async () => {
    const workspaceId = await workspace();
    const agents = [await agent(workspaceId, ["alpha"]), await agent(workspaceId, ["beta"])];
    const fingerprintSha256 = newFingerprint();
    const holder = await db.connect();
    const pools = agents.map((_agent, index) => new Pool({ ...connection, database, application_name: `discovery_race_${index}` }));
    try {
      await holder.query("BEGIN");
      await holder.query("SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))", [workspaceId]);
      const pending = [];
      // Queue both agents behind the admission lock, in a known order.
      for (const [index, principal] of agents.entries()) {
        pending.push(persistAgentDiscoveryEvidenceBatch({ dbPool: pools[index], agent: principal,
          envelope: { sequence: ++sequence },
          evidenceItems: [observation(`/etc/ssl/shared-${index}.pem`, { fingerprintSha256 })] }));
        await waitUntilBlocked(`discovery_race_${index}`);
      }
      await holder.query("COMMIT");
      await Promise.all(pending);
    } finally {
      await holder.query("ROLLBACK");
      holder.release();
      await Promise.all(pools.map((pool) => pool.end()));
    }
    assert.deepEqual(await groupsOf(workspaceId), [{ groups: ["alpha"], legacy: "alpha" }]);
    const linked = await db.query("SELECT DISTINCT token_id FROM managed_certificates WHERE workspace_id=$1", [workspaceId]);
    assert.equal(linked.rows.length, 1);
  });

  it("makes a group deletion wait for the discovery that is using the group", async () => {
    const workspaceId = await workspace();
    const principal = await agent(workspaceId, ["alpha", "beta"]);
    const deletion = new Pool({ ...connection, database, application_name: "discovery_group_deletion" });
    const paused = await db.connect();
    let removed;
    try {
      // Hold the discovery open just before it commits.
      const query = paused.query.bind(paused);
      const client = {
        release() {},
        async query(sql, params) {
          if (sql === "COMMIT") {
            removed = deletion.query("UPDATE workspace_settings SET contact_groups=$2::jsonb WHERE workspace_id=$1",
              [workspaceId, JSON.stringify([{ id: "beta" }, { id: "fallback" }])]);
            await waitUntilBlocked("discovery_group_deletion");
          }
          return query(sql, params);
        },
      };
      await persistAgentDiscoveryEvidenceBatch({ dbPool: { connect: async () => client }, agent: principal,
        envelope: { sequence: ++sequence }, evidenceItems: [observation("/etc/ssl/deletion.pem")] });
      await removed;
      // The settings route then drops memberships of deleted groups, and finds this one.
      const cleaned = await db.query(`DELETE FROM token_contact_groups
        WHERE workspace_id=$1 AND contact_group_id != ALL($2::text[]) RETURNING contact_group_id`,
      [workspaceId, ["beta", "fallback"]]);
      assert.deepEqual(cleaned.rows, [{ contact_group_id: "alpha" }]);
    } finally {
      paused.release();
      await deletion.end();
    }
  });

  it("creates no routing while the quota refuses a certificate, then uses the agent's current groups", async () => {
    const workspaceId = await workspace({ limit: 0 });
    const principal = await agent(workspaceId, ["alpha"]);
    const item = observation("/etc/ssl/quota.pem");
    assert.equal((await send(principal, item)).items[0].unmanaged, true);
    assert.deepEqual(await routing(workspaceId), []);
    assert.equal((await db.query("SELECT 1 FROM token_contact_groups WHERE workspace_id=$1", [workspaceId])).rows.length, 0);
    await db.query("UPDATE workspaces SET certops_managed_identity_limit=1 WHERE id=$1", [workspaceId]);
    await assignAgent(principal, ["beta"]);
    // A replay of the refused report still enrolls nothing.
    assert.equal((await send(principal, item)).duplicateCount, 1);
    assert.deepEqual(await routing(workspaceId), []);
    await send(principal, { ...item, evidenceId: randomUUID() });
    assert.deepEqual(await groupsOf(workspaceId), [{ groups: ["beta"], legacy: "beta" }]);
  });
});
