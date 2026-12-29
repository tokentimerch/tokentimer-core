"use strict";

const { after, before, it } = require("node:test");
const assert = require("node:assert/strict");
const { mkdtemp, rm, writeFile } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { randomUUID } = require("node:crypto");
const { Pool } = require("pg");
const { MIGRATION_V1_SQL, MIGRATION_V2_SQL } = require("../../apps/api/migrations/sso-schema.js");
const { migrations } = require("../../apps/api/migrations/migrate.js");
const registry = require("../../apps/api/sso/provider-registry.js");
const { reconcileSsoProvidersFromEnv, upsertManifestProvider } = require("../../apps/api/sso/bootstrap-from-env.js");
const { generateSelfSignedCert } = require("../../scripts/proxy-smoke/cert-gen.js");

const schema = "sso_provider_test_" + randomUUID().replaceAll("-", "");
const connection = {
  host: process.env.DB_HOST || "localhost",
  port: process.env.DB_PORT || 5432,
  user: process.env.DB_USER || "tokentimer",
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || "tokentimer",
};
const setup = new Pool(connection);
const pool = new Pool({ ...connection, options: `-c search_path=${schema},public` });
const oidc = { issuer: "https://idp.example.test", client_id: "tokentimer" };
const saml = { issuer: "tokentimer", entry_point: "https://idp.example.test/saml", cert: "fixture" };
const numericPeer = "2147483648";
let schemaCreated;

before(async () => {
  await setup.query(`CREATE SCHEMA ${schema}`);
  schemaCreated = true;
  await pool.query(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, is_admin BOOLEAN, auth_method TEXT, password_hash TEXT, email_verified BOOLEAN, email TEXT, display_name TEXT, updated_at TIMESTAMPTZ);
    CREATE TABLE workspaces (id UUID PRIMARY KEY, created_by INTEGER REFERENCES users, name TEXT);
    CREATE TABLE workspace_memberships (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id INTEGER REFERENCES users,
      workspace_id UUID REFERENCES workspaces, role TEXT NOT NULL, invited_by INTEGER REFERENCES users,
      UNIQUE(user_id, workspace_id)
    );
    CREATE TABLE workspace_invitations (
      id UUID PRIMARY KEY, workspace_id UUID REFERENCES workspaces, role TEXT NOT NULL,
      email TEXT NOT NULL, accepted_at TIMESTAMPTZ
    );
    CREATE TABLE audit_events (
      id BIGSERIAL PRIMARY KEY, actor_user_id INTEGER REFERENCES users, subject_user_id INTEGER,
      action TEXT NOT NULL, target_type TEXT, target_id INTEGER, channel TEXT, metadata JSONB, workspace_id UUID,
      occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE system_settings (id INTEGER PRIMARY KEY, sso_config_version BIGINT, updated_at TIMESTAMPTZ, sso_global_settings JSONB DEFAULT '{}');
    INSERT INTO system_settings VALUES (1, 1, NOW());
    INSERT INTO users (id, is_admin, auth_method, password_hash, email_verified, email, display_name)
    VALUES (1, TRUE, 'local', '$2b$12$' || repeat('A', 53), TRUE, 'admin@example.test', 'Local Admin');
    ${MIGRATION_V1_SQL}
    ${MIGRATION_V2_SQL}
    ${migrations.find(({ name }) => name === "system_admin_membership_origin").sql}
  `);
});

after(async () => {
  await pool.end();
  try {
    if (schemaCreated) await setup.query(`DROP SCHEMA ${schema} CASCADE`);
  } finally {
    await setup.end();
  }
});

it("admits one provider total across concurrent OIDC and SAML activations", async () => {
  await registry.createProvider(pool, { type: "oidc", slug: "openid", config: oidc });
  await registry.createProvider(pool, { type: "oidc", slug: numericPeer, config: oidc });
  await registry.createProvider(pool, { type: "saml", slug: "assertion", config: saml });
  assert.deepEqual(await registry.enabledProviderRows(pool), []);
  const results = await Promise.allSettled([
    registry.updateProvider(pool, "openid", { enabled: true }),
    registry.updateProvider(pool, numericPeer, { enabled: true }),
    registry.updateProvider(pool, "assertion", { enabled: true }),
  ]);
  const conflicts = results.filter(result => result.status === "rejected");
  assert.equal(conflicts.length, 2);
  for (const { reason } of conflicts) {
    assert.equal(reason.code, "active_provider_exists");
    assert.match(reason.message, /one active SSO provider, either OIDC or SAML/);
  }
  assert.equal((await registry.enabledProviderRows(pool)).length, 1);
  await assert.rejects(
    registry.createProvider(pool, { type: "saml", slug: "second", enabled: true, config: saml }),
    { code: "active_provider_exists" },
  );
  assert.equal(await registry.getProvider(pool, "second"), null);
});

it("requires explicit selection and local recovery, retaining peer links and auditing the disable", async () => {
  await pool.query("UPDATE sso_providers SET enabled = TRUE");
  await pool.query(`
    INSERT INTO external_identities (user_id, provider_slug, protocol, subject_id)
    VALUES (1, 'openid', 'oidc', 'previous-oidc'), (1, $1, 'oidc', 'peer'),
           (1, 'assertion', 'saml', 'previous-saml')
  `, [numericPeer]);
  await assert.rejects(
    registry.updateProvider(pool, numericPeer, { enabled: false }),
    { code: "provider_selection_required" },
  );
  await registry.updateProvider(pool, "openid", { enabled: true, displayName: "Renamed" });
  assert.equal((await registry.enabledProviderRows(pool)).length, 3);
  assert.equal((await registry.getProvider(pool, "openid")).runtime.lastReason, "provider_selection_required");
  assert.equal((await registry.getProvider(pool, "assertion")).runtime.lastReason, "provider_selection_required");
  assert.equal((await registry.listProviders(pool)).every(row => row.runtime.lastReason === "provider_selection_required"), true);
  await pool.query("UPDATE users SET email_verified = FALSE WHERE id = 1");
  await assert.rejects(
    registry.updateProvider(pool, "openid", { enabled: true, selectForSignIn: true }),
    { code: "last_login_method" },
  );
  assert.equal((await registry.enabledProviderRows(pool)).length, 3);
  await pool.query("UPDATE users SET email_verified = TRUE WHERE id = 1");
  await registry.updateProvider(pool, "openid", { enabled: true, selectForSignIn: true }, { userId: 1 });
  assert.deepEqual(await registry.enabledProviderRows(pool), [{ slug: "openid", type: "oidc" }]);
  assert.equal((await registry.listProviders(pool)).length, 3);
  assert.equal((await pool.query("SELECT * FROM external_identities")).rowCount, 3);
  assert.deepEqual((await pool.query(
    `SELECT target_id, metadata->>'selected_provider_slug' AS selected,
             metadata->>'slug' AS slug, metadata->>'type' AS type
       FROM audit_events WHERE action = 'SSO_PROVIDER_DISABLED' AND metadata->>'slug' IN ($1, 'assertion')
       ORDER BY slug`,
    [numericPeer],
  )).rows, [
    { target_id: null, selected: "openid", slug: numericPeer, type: "oidc" },
    { target_id: null, selected: "openid", slug: "assertion", type: "saml" },
  ]);
});

it("reconciles the one-provider bootstrap policy and shares the API transaction lock", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "sso-provider-test-"));
  const manifestPath = join(dir, "providers.json");
  const previous = process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
  process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = manifestPath;
  t.after(async () => {
    if (previous === undefined) delete process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
    else process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = previous;
    await rm(dir, { recursive: true, force: true });
  });
  const entries = [
    { slug: "openid", type: "oidc", config: oidc },
    { slug: "assertion", type: "saml", config: saml },
  ];
  await writeFile(manifestPath, JSON.stringify({ providers: entries }));
  await reconcileSsoProvidersFromEnv(pool, { logger: {} });
  assert.deepEqual(await registry.enabledProviderRows(pool), []);
  const mixed = entries.map(entry => ({ ...entry, enabled: true }));
  await writeFile(manifestPath, JSON.stringify({ providers: mixed }));
  await assert.rejects(reconcileSsoProvidersFromEnv(pool, { logger: {} }), { code: "active_provider_exists" });
  assert.deepEqual(await registry.enabledProviderRows(pool), []);

  await pool.query("UPDATE sso_providers SET enabled = TRUE WHERE slug IN ('openid', 'assertion')");
  await writeFile(manifestPath, JSON.stringify({ providers: entries }));
  assert.deepEqual(await reconcileSsoProvidersFromEnv(pool, { logger: {} }), {
    skipped: true, reason: "provider_selection_required",
  });
  assert.equal((await registry.enabledProviderRows(pool)).length, 2);

  await writeFile(manifestPath, JSON.stringify({ providers: [entries[0], mixed[1]] }));
  await pool.query("UPDATE users SET email_verified = FALSE WHERE id = 1");
  assert.deepEqual(await reconcileSsoProvidersFromEnv(pool, { logger: {} }), {
    skipped: true, reason: "provider_selection_required",
  });
  assert.equal((await registry.enabledProviderRows(pool)).length, 2);
  await pool.query("UPDATE users SET email_verified = TRUE WHERE id = 1");
  await reconcileSsoProvidersFromEnv(pool, { logger: {} });
  assert.deepEqual(await registry.enabledProviderRows(pool), [{ slug: "assertion", type: "saml" }]);

  await registry.updateProvider(pool, "assertion", { enabled: false });
  await registry.createProvider(pool, { type: "oidc", slug: "api-oidc", config: oidc });
  const results = await Promise.allSettled([
    reconcileSsoProvidersFromEnv(pool, { logger: {} }),
    registry.updateProvider(pool, "api-oidc", { enabled: true }),
  ]);
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
  assert.equal(results.find(result => result.status === "rejected").reason.code, "active_provider_exists");
  assert.equal((await registry.enabledProviderRows(pool)).length, 1);
  const [active] = await registry.enabledProviderRows(pool);
  await registry.updateProvider(pool, active.slug, { enabled: false });
});

it("retains the previous SAML certificate and locks when the replacement env is empty", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "sso-cert-env-test-"));
  const manifestPath = join(dir, "providers.json");
  const envName = "TT_TEST_SAML_SIGNING_CERT";
  const previous = process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
  const previousCert = process.env[envName];
  process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = manifestPath;
  process.env[envName] = "previous-signing-certificate";
  t.after(async () => {
    if (previous === undefined) delete process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
    else process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = previous;
    if (previousCert === undefined) delete process.env[envName];
    else process.env[envName] = previousCert;
    await rm(dir, { recursive: true, force: true });
  });

  const slug = "saml-cert-env";
  await writeFile(manifestPath, JSON.stringify({ providers: [{
    slug, type: "saml", config: { issuer: saml.issuer, entry_point: saml.entry_point },
    secrets: { cert_env: envName },
  }] }));
  await reconcileSsoProvidersFromEnv(pool, { logger: {} });
  const before = await registry.getProvider(pool, slug);
  assert.equal(before.config.cert, "previous-signing-certificate");
  assert.ok(before.locked_fields.includes("config.cert"));

  process.env[envName] = " ";
  await assert.rejects(reconcileSsoProvidersFromEnv(pool, { logger: {} }), {
    code: "bootstrap_secret_missing",
    message: "SSO bootstrap is missing required provider environment variables.",
  });
  const after = await registry.getProvider(pool, slug);
  assert.deepEqual(after.config, before.config);
  assert.deepEqual(after.locked_fields, before.locked_fields);

  await writeFile(manifestPath, "credential-looking malformed JSON");
  await assert.rejects(reconcileSsoProvidersFromEnv(pool, { logger: {} }), {
    code: "bootstrap_manifest_invalid",
    message: "SSO_PROVIDERS_BOOTSTRAP_FILE must contain valid JSON.",
  });
});

it("reports a missing SSO environment reference without echoing a pasted credential", async () => {
  const standardReference = "SSO_TT_TEST_MISSING_OIDC_SECRET";
  const pastedCredential = "examplePastedCredential1234567890";
  const probe = (reference) => upsertManifestProvider(pool, {
    slug: "env-reference",
    type: "oidc",
    config: oidc,
    secrets: { client_secret: reference },
  });
  await assert.rejects(probe(standardReference), {
    code: "bootstrap_secret_missing",
    message: "SSO bootstrap is missing required provider environment variables.",
  });
  await assert.rejects(probe(pastedCredential), (err) => {
    assert.equal(err.code, "bootstrap_secret_missing");
    assert.equal(err.message, "SSO bootstrap is missing required provider environment variables.");
    assert.ok(!err.message.includes(pastedCredential));
    return true;
  });
  assert.equal(await registry.getProvider(pool, "env-reference"), null);
});

it("refuses GitOps bootstrap when the keyring cannot store manifest secrets", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "sso-keyring-bootstrap-"));
  const manifestPath = join(dir, "providers.json");
  const previousBootstrap = process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
  const previousKey = process.env.SSO_SECRETS_KEYRING;
  const previousFile = process.env.SSO_SECRETS_KEYRING_FILE;
  const secretEnv = "TT_TEST_OIDC_CLIENT_SECRET";
  const previousSecret = process.env[secretEnv];
  process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = manifestPath;
  delete process.env.SSO_SECRETS_KEYRING;
  delete process.env.SSO_SECRETS_KEYRING_FILE;
  process.env[secretEnv] = "client-secret-value";
  t.after(async () => {
    if (previousBootstrap === undefined) delete process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
    else process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = previousBootstrap;
    if (previousKey === undefined) delete process.env.SSO_SECRETS_KEYRING;
    else process.env.SSO_SECRETS_KEYRING = previousKey;
    if (previousFile === undefined) delete process.env.SSO_SECRETS_KEYRING_FILE;
    else process.env.SSO_SECRETS_KEYRING_FILE = previousFile;
    if (previousSecret === undefined) delete process.env[secretEnv];
    else process.env[secretEnv] = previousSecret;
    await rm(dir, { recursive: true, force: true });
  });
  await writeFile(manifestPath, JSON.stringify({ providers: [{
    slug: "keyring-missing", type: "oidc", enabled: false, config: oidc,
    secrets: { client_secret: secretEnv },
  }] }));
  await assert.rejects(reconcileSsoProvidersFromEnv(pool, { logger: {} }), { code: "sso_secrets_keyring_required" });
  assert.equal(await registry.getProvider(pool, "keyring-missing"), null);
});

it("keeps linked OIDC subjects bound to the original issuer", async () => {
  await assert.rejects(
    registry.updateProvider(pool, "openid", { config: { issuer: oidc.issuer + "/" } }),
    { code: "issuer_has_linked_accounts" },
  );
  assert.equal((await registry.getProvider(pool, "openid")).config.issuer, oidc.issuer);
});

it("returns committed provider changes with a single database connection", async () => {
  const single = new Pool({ ...connection, options: "-c search_path=" + schema + ",public", max: 1, connectionTimeoutMillis: 2000 });
  try {
    const created = await registry.createProvider(single, { type: "oidc", slug: "single", config: oidc });
    assert.equal(created.slug, "single");
    const updated = await registry.updateProvider(single, "single", { displayName: "Single connection" });
    assert.equal(updated.displayName, "Single connection");
  } finally {
    await single.end();
  }
});

it("recognizes an existing verified local administrator when bootstrap is disabled", async () => {
  const saved = process.env.DISABLE_ADMIN_BOOTSTRAP;
  process.env.DISABLE_ADMIN_BOOTSTRAP = "true";
  try {
    const { evaluateLoginReachability } = require("../../apps/api/sso/login-reachability.js");
    const options = { changingSlug: "openid", getRuntimeStatus: () => ({}) };
    assert.equal((await evaluateLoginReachability(pool, options)).hasUsableLocalAdmin, true);
    await pool.query("UPDATE users SET email_verified = FALSE WHERE id = 1");
    assert.equal((await evaluateLoginReachability(pool, options)).hasUsableLocalAdmin, false);
    await pool.query("UPDATE users SET auth_method = 'sso' WHERE id = 1");
    assert.equal((await evaluateLoginReachability(pool, options)).hasUsableLocalAdmin, true);
    await pool.query("UPDATE users SET auth_method = 'local', email_verified = TRUE WHERE id = 1");
    assert.equal((await evaluateLoginReachability(pool, { ...options, localAuthEnabled: false })).hasUsableLocalAdmin, false);
  } finally {
    if (saved === undefined) delete process.env.DISABLE_ADMIN_BOOTSTRAP;
    else process.env.DISABLE_ADMIN_BOOTSTRAP = saved;
  }
});

it("commits concurrent SSO policy edits and versions from locked settings snapshots", async () => {
  const settings = require("../../apps/api/services/systemSettings.js");
  const { saveVersionedSsoSettings, getSsoConfigVersion } = require("../../apps/api/sso/sso-config-version.js");
  const { SSO_GLOBAL_ENV_MAP } = require("../../apps/api/sso/sso-global-settings-schema.js");
  settings.registerJsonColumn("sso_global_settings", { envMap: SSO_GLOBAL_ENV_MAP });
  const save = (values) => saveVersionedSsoSettings(settings.saveJsonColumn, pool, "sso_global_settings", values, null, { strictKeys: true });
  const before = await getSsoConfigVersion(pool);
  await Promise.all([save({ strict_membership_sync: true }), save({ idp_http_timeout_ms: 19000 })]);
  assert.deepEqual((await pool.query("SELECT sso_global_settings FROM system_settings")).rows[0].sso_global_settings,
    { strict_membership_sync: true, idp_http_timeout_ms: 19000 });
  assert.equal(await getSsoConfigVersion(pool), before + 2);
  await assert.rejects(save({ unknown: true }), { code: "JSON_COLUMN_UNKNOWN_KEYS" });
  assert.equal(await getSsoConfigVersion(pool), before + 2);
});

it("consumes each pending SSO invitation once and honors changes before acceptance", async () => {
  const { acceptPendingInvitations } = require("../../apps/api/services/workspace.js");
  const workspace = randomUUID();
  await pool.query("INSERT INTO workspaces VALUES($1, 1)", [workspace]);
  await pool.query("INSERT INTO users(id) VALUES(2), (3)");
  const email = "invited@example.test";
  const options = { sso: true, verifiedEmail: email };
  async function invite() {
    const id = randomUUID();
    await pool.query("INSERT INTO workspace_invitations VALUES($1,$2,'viewer',$3,NULL)", [id, workspace, email]);
    return id;
  }

  // Synchronize the two lookups before either login can claim the invitation.
  const bothRead = Promise.withResolvers();
  let readers = 0;
  const concurrent = {
    async query(sql, params) {
      const result = await pool.query(sql, params);
      if (sql.startsWith("SELECT id, email")) {
        if (++readers === 2) bothRead.resolve();
        await bothRead.promise;
      }
      return result;
    },
  };
  await invite();
  const claims = await Promise.all([2, 3].map(userId => acceptPendingInvitations(concurrent, userId, email, options)));
  assert.equal(claims.flat().length, 1);
  assert.equal((await pool.query("SELECT user_id FROM workspace_memberships WHERE workspace_id=$1", [workspace])).rowCount, 1);

  for (const replacementRole of ["workspace_manager", null]) {
    const id = await invite();
    const changed = {
      async query(sql, params) {
        const result = await pool.query(sql, params);
        if (sql.startsWith("SELECT id, email")) {
          if (replacementRole) await pool.query("UPDATE workspace_invitations SET role=$2 WHERE id=$1", [id, replacementRole]);
          else await pool.query("DELETE FROM workspace_invitations WHERE id=$1", [id]);
        }
        return result;
      },
    };
    const accepted = await acceptPendingInvitations(changed, 2, email, options);
    assert.deepEqual(accepted, replacementRole ? [{ workspace_id: workspace, role: replacementRole }] : []);
  }
});

it("keeps an accepted explicit invitation after IdP group access is removed", async () => {
  const { acceptPendingInvitations } = require("../../apps/api/services/workspace.js");
  const { applyResolution } = require("../../apps/api/sso/group-resolver.js");
  const workspace = randomUUID();
  const userId = 20;
  const email = "mapped-and-invited@example.test";
  await pool.query("INSERT INTO workspaces VALUES($1, 1)", [workspace]);
  await pool.query("INSERT INTO users(id) VALUES($1)", [userId]);
  await registry.updateProvider(pool, "openid", { enabled: true });
  try {
    await applyResolution({
      pool, userId, providerSlug: "openid",
      resolution: { workspaceGrants: [{ workspace_id: workspace, role: "viewer" }], revoked: [] },
    });
    await pool.query("INSERT INTO workspace_invitations VALUES($1,$2,'workspace_manager',$3,NULL)",
      [randomUUID(), workspace, email]);
    await acceptPendingInvitations(pool, userId, email, { sso: true, verifiedEmail: email });
    await applyResolution({
      pool, userId, providerSlug: "openid",
      resolution: { workspaceGrants: [], revoked: [{ workspace_id: workspace }] },
    });

    assert.deepEqual((await pool.query(
      "SELECT role, source, source_provider_slug FROM workspace_memberships WHERE user_id=$1 AND workspace_id=$2",
      [userId, workspace],
    )).rows, [{ role: "workspace_manager", source: "manual", source_provider_slug: null }]);
  } finally {
    await registry.updateProvider(pool, "openid", { enabled: false });
  }
});

// Run a change while another transaction deletes the workspace. Neither may fail.
async function whileDeletingWorkspace(id, change, { membersGone = false, whileWaiting = async () => {} } = {}) {
  const deletion = await pool.connect();
  const deleteMembers = () => deletion.query("DELETE FROM workspace_memberships WHERE workspace_id = $1", [id]);
  let outcome;
  try {
    const { rows: [{ pid }] } = await deletion.query("SELECT pg_backend_pid() AS pid");
    await deletion.query("BEGIN");
    // A deletion locks the workspace, then reaches its memberships.
    await deletion.query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE", [id]);
    if (membersGone) await deleteMembers();
    outcome = change().then(() => null, (error) => error);
    let waiting = false;
    for (let attempt = 0; attempt < 100 && !waiting; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      waiting = (await pool.query(
        "SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))", [pid])).rowCount > 0;
    }
    assert.equal(waiting, true, "the change must wait for the deletion");
    await whileWaiting();
    if (!membersGone) await deleteMembers();
    await deletion.query("DELETE FROM workspaces WHERE id = $1", [id]);
    await deletion.query("COMMIT");
  } catch (error) {
    await deletion.query("ROLLBACK");
    throw error;
  } finally {
    deletion.release();
  }
  assert.equal(await outcome, null);
}

async function withSystemAdminProvider(userId, groups, run) {
  const { resolveSsoBindings, applyResolution } = require("../../apps/api/sso/group-resolver.js");
  const { applyManualSystemAdmin } = require("../../apps/api/sso/system-admin-sync.js");
  // Workspaces are locked in this order.
  const ids = Array.from({ length: 3 }, () => randomUUID()).sort();
  const workspaces = Object.fromEntries(["manager", "viewer", "unmapped"].map((name, index) => [name, ids[index]]));
  await pool.query("INSERT INTO users(id, email) VALUES($1, $2)", [userId, `person-${userId}@example.test`]);
  for (const id of Object.values(workspaces)) await pool.query("INSERT INTO workspaces VALUES($1, 1)", [id]);
  await pool.query(
    `INSERT INTO sso_group_role_mappings (provider_slug, idp_group, role, workspace_id)
     VALUES ('openid', 'platform', 'admin', NULL),
            ('openid', 'team', 'workspace_manager', $1), ('openid', 'team', 'viewer', $2)`,
    [workspaces.manager, workspaces.viewer],
  );
  await registry.updateProvider(pool, "openid", { enabled: true });
  const resolve = (options) =>
    resolveSsoBindings({ pool, providerSlug: "openid", userId, idpGroups: groups, ...options });
  const apply = (resolution, db = pool) => applyResolution({ pool: db, userId, providerSlug: "openid", resolution });
  const setSystemAdmin = async (isAdminManual) => {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const updated = await applyManualSystemAdmin(client, { userId, isAdminManual, actorUserId: 1 });
      await client.query("COMMIT");
      return updated;
    } finally {
      client.release();
    }
  };
  const access = async () => {
    const { rows } = await pool.query(
      "SELECT workspace_id, role, source FROM workspace_memberships WHERE user_id = $1", [userId]);
    return Object.fromEntries(Object.entries(workspaces).map(([name, id]) => {
      const row = rows.find((item) => item.workspace_id === id);
      return [name, row ? `${row.role}/${row.source}` : null];
    }));
  };
  try {
    await run({ resolve, apply, setSystemAdmin, access, workspaces });
  } finally {
    await pool.query("DELETE FROM sso_group_role_mappings WHERE provider_slug = 'openid'");
    await registry.updateProvider(pool, "openid", { enabled: false });
  }
}

const everyWorkspace = { manager: "workspace_manager/sso", viewer: "workspace_manager/sso", unmapped: "workspace_manager/sso" };
const mappedOnly = { manager: "workspace_manager/sso", viewer: "viewer/sso", unmapped: null };

it("keeps only mapped access after a group-granted system admin is removed", () =>
  withSystemAdminProvider(30, ["platform", "team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await apply(await resolve());
    assert.deepEqual(await access(), everyWorkspace);
    const updated = await setSystemAdmin(false);
    assert.equal(updated.is_admin, false);
    assert.deepEqual(await access(), mappedOnly);
  }));

it("lets a group mapping take over access created by the system admin role", () =>
  withSystemAdminProvider(31, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await setSystemAdmin(true);
    assert.equal((await access()).manager, "workspace_manager/manual");
    await apply(await resolve());
    await setSystemAdmin(false);
    assert.deepEqual(await access(), mappedOnly);
  }));

it("does not restore system admin access when the role is removed during sign-in", () =>
  withSystemAdminProvider(32, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await setSystemAdmin(true);
    const resolution = await resolve();
    assert.equal(resolution.effectiveSystemAdmin, true);
    await setSystemAdmin(false);
    await apply(resolution);
    assert.deepEqual(await access(), mappedOnly);
    assert.equal((await pool.query("SELECT is_admin FROM users WHERE id = 32")).rows[0].is_admin, false);
  }));

it("keeps mapped access when the mapping ends before the system admin role", () =>
  withSystemAdminProvider(33, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await apply(await resolve());
    await setSystemAdmin(true);
    await pool.query("DELETE FROM sso_group_role_mappings WHERE idp_group = 'team'");
    await apply(await resolve());
    assert.deepEqual(await access(), { ...everyWorkspace, unmapped: "workspace_manager/manual" });
    await setSystemAdmin(false);
    assert.deepEqual(await access(), mappedOnly);
  }));

it("restores a mapped Viewer raised at sign-in after the mapping ended", () =>
  withSystemAdminProvider(34, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await apply(await resolve());
    await pool.query("UPDATE users SET is_admin = TRUE, is_admin_manual = TRUE WHERE id = 34");
    await pool.query("DELETE FROM sso_group_role_mappings WHERE idp_group = 'team'");
    await apply(await resolve());
    assert.deepEqual(await access(), everyWorkspace);
    await setSystemAdmin(false);
    assert.deepEqual(await access(), mappedOnly);
  }));

it("keeps full access when the system admin role is given during sign-in", () =>
  withSystemAdminProvider(35, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    const resolution = await resolve();
    assert.equal(resolution.effectiveSystemAdmin, false);
    await setSystemAdmin(true);
    await apply(resolution);
    assert.deepEqual(await access(), { ...everyWorkspace, unmapped: "workspace_manager/manual" });
    await setSystemAdmin(false);
    assert.deepEqual(await access(), mappedOnly);
  }));

it("waits for a workspace deletion before a mapping takes over access from a role given during sign-in", () =>
  withSystemAdminProvider(49, ["team"], async ({ resolve, apply, setSystemAdmin, access, workspaces }) => {
    const resolution = await resolve();
    await setSystemAdmin(true);
    await pool.query("DELETE FROM sso_group_role_mappings WHERE workspace_id = $1", [workspaces.viewer]);
    // Only one attempt: a sign-in that first took the membership would end in a deadlock here.
    const db = signInPool();
    await whileDeletingWorkspace(workspaces.viewer, () => apply(resolution, db));
    assert.equal(db.attempts, 1);
    assert.deepEqual(await access(), { manager: "workspace_manager/sso", viewer: null, unmapped: "workspace_manager/manual" });
  }));

it("follows a group mapping lowered to Viewer while the person is a system admin", () =>
  withSystemAdminProvider(37, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await apply(await resolve());
    await setSystemAdmin(true);
    await pool.query("UPDATE sso_group_role_mappings SET role = 'viewer' WHERE idp_group = 'team'");
    await apply(await resolve());
    assert.deepEqual(await access(), { ...everyWorkspace, unmapped: "workspace_manager/manual" });
    await setSystemAdmin(false);
    assert.deepEqual(await access(), { ...mappedOnly, manager: "viewer/sso" });
  }));

it("removes access that strict sync would have removed without the system admin role", () =>
  withSystemAdminProvider(38, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
    await apply(await resolve({ strictSync: true }));
    await setSystemAdmin(true);
    await apply(await resolve({ strictSync: true, idpGroups: [] }));
    assert.deepEqual(await access(), { ...everyWorkspace, unmapped: "workspace_manager/manual" });
    await setSystemAdmin(false);
    assert.deepEqual(await access(), { manager: null, viewer: null, unmapped: null });
  }));

it("removes mapped access that ends at the sign-in that grants the role, only under strict sync", async () => {
  for (const [userId, strictSync, left] of [[39, true, null], [40, false, "viewer/sso"]]) {
    await withSystemAdminProvider(userId, ["team"], async ({ resolve, apply, setSystemAdmin, access }) => {
      await apply(await resolve({ strictSync }));
      await apply(await resolve({ strictSync, idpGroups: ["platform"] }));
      assert.deepEqual(await access(), everyWorkspace);
      await setSystemAdmin(false);
      assert.equal((await access()).viewer, left);
    });
  }
});

it("applies group mappings to SSO access from before the origin was recorded", async () => {
  for (const [userId, strictSync, unmapped] of [[41, false, "workspace_manager/sso"], [42, true, null]]) {
    await withSystemAdminProvider(userId, ["platform", "team"], async ({ resolve, apply, setSystemAdmin, access }) => {
      await apply(await resolve({ strictSync }));
      await pool.query("UPDATE workspace_memberships SET system_admin_grant = NULL WHERE user_id = $1", [userId]);
      await apply(await resolve({ strictSync }));
      assert.deepEqual(await access(), everyWorkspace);
      await setSystemAdmin(false);
      assert.deepEqual(await access(), { ...mappedOnly, unmapped });
    });
  }
});

it("signs in when a workspace is deleted after the mappings were read", () =>
  withSystemAdminProvider(43, ["platform", "team"], async ({ resolve, apply, access, workspaces }) => {
    const resolution = await resolve();
    await pool.query("DELETE FROM sso_group_role_mappings WHERE workspace_id = $1", [workspaces.viewer]);
    await pool.query("DELETE FROM workspaces WHERE id = $1", [workspaces.viewer]);
    await apply(resolution);
    assert.deepEqual(await access(), { ...everyWorkspace, viewer: null });
  }));

it("signs in while a workspace of the person is being deleted", () =>
  withSystemAdminProvider(44, ["platform", "team"], async ({ resolve, apply, access, workspaces }) => {
    await apply(await resolve());
    const resolution = await resolve();
    await pool.query("DELETE FROM sso_group_role_mappings WHERE workspace_id = $1", [workspaces.viewer]);
    await whileDeletingWorkspace(workspaces.viewer, () => apply(resolution), { membersGone: true });
    assert.deepEqual(await access(), { ...everyWorkspace, viewer: null });
  }));

it("keeps a role given while a sign-in waits for the deletion of another workspace", () =>
  withSystemAdminProvider(45, ["platform", "team"], async ({ resolve, apply, setSystemAdmin, access, workspaces }) => {
    const resolution = await resolve();
    await pool.query("DELETE FROM sso_group_role_mappings WHERE workspace_id = $1", [workspaces.viewer]);
    await whileDeletingWorkspace(workspaces.viewer, () => apply(resolution), {
      whileWaiting: () => pool.query(
        "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (45, $1, 'workspace_manager')",
        [workspaces.unmapped]),
    });
    const expected = { manager: "workspace_manager/sso", viewer: null, unmapped: "workspace_manager/manual" };
    assert.deepEqual(await access(), expected);
    await setSystemAdmin(false);
    assert.deepEqual(await access(), expected);
  }));

it("removes access added while the removal of the role waits for a workspace deletion", () =>
  withSystemAdminProvider(46, [], async ({ setSystemAdmin, access, workspaces }) => {
    await setSystemAdmin(true);
    await pool.query("DELETE FROM workspace_memberships WHERE user_id = 46 AND workspace_id = $1", [workspaces.unmapped]);
    await pool.query("DELETE FROM sso_group_role_mappings WHERE workspace_id = $1", [workspaces.viewer]);
    await whileDeletingWorkspace(workspaces.viewer, () => setSystemAdmin(false), {
      whileWaiting: () => pool.query(
        `INSERT INTO workspace_memberships (user_id, workspace_id, role, system_admin_grant)
         VALUES (46, $1, 'workspace_manager', 'created')`, [workspaces.unmapped]),
    });
    assert.deepEqual(await access(), { manager: null, viewer: null, unmapped: null });
  }));

// Runs a step when a sign-in is about to write its last access. The first attempts can fail there.
function signInPool({ failures = 0, beforeLastAccess = async () => {} } = {}) {
  return {
    attempts: 0,
    async connect() {
      const client = await pool.connect();
      this.attempts += 1;
      const fails = this.attempts <= failures;
      return {
        release: () => client.release(),
        query: async (text, values) => {
          if (text.includes("missing AS MATERIALIZED")) {
            if (fails) throw Object.assign(new Error("deadlock detected"), { code: "40P01" });
            await beforeLastAccess(client);
          }
          return client.query(text, values);
        },
      };
    },
  };
}

// Each new ID comes first in the lock order, although the table stores the workspace last.
let lowestId = 1000;
const firstWorkspaceId = () => `${String(lowestId -= 1).padStart(8, "0")}-0000-4000-8000-000000000000`;
const createWorkspace = (id) => pool.query("INSERT INTO workspaces VALUES($1, 1)", [id]);

async function setSystemAdminRole(userId, isAdminManual) {
  const { applyManualSystemAdmin } = require("../../apps/api/sso/system-admin-sync.js");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await applyManualSystemAdmin(client, { userId, isAdminManual, actorUserId: 1 });
    await client.query("COMMIT");
    return null;
  } catch (error) {
    await client.query("ROLLBACK");
    return error;
  } finally {
    client.release();
  }
}

async function untilOneWaitsFor(client) {
  const { rows: [{ pid }] } = await client.query("SELECT pg_backend_pid() AS pid");
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if ((await pool.query("SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))", [pid])).rowCount) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.fail("nothing waits for this transaction");
}

const rolesIn = async (workspaceId) => Object.fromEntries((await pool.query(
  "SELECT user_id, role FROM workspace_memberships WHERE workspace_id = $1", [workspaceId])).rows
  .map(({ user_id, role }) => [user_id, role]));

for (const [userId, failures, name] of [[47, 0, "a sign-in"], [50, 1, "the second attempt of a sign-in"]]) {
  it(`gives the role to someone else during ${name} that did not know a new workspace`, () =>
    withSystemAdminProvider(userId, ["platform"], async ({ resolve, apply, access }) => {
      const other = userId + 1;
      await pool.query("INSERT INTO users(id, email) VALUES($1, $2)", [other, `person-${other}@example.test`]);
      const resolution = await resolve();
      const created = firstWorkspaceId();
      await createWorkspace(created);
      let given;
      const db = signInPool({ failures, beforeLastAccess: async (client) => {
        given = setSystemAdminRole(other, true);
        await untilOneWaitsFor(client);
      } });
      await apply(resolution, db);
      assert.equal(await given, null);
      assert.equal(db.attempts, failures + 1);
      assert.deepEqual(await access(), everyWorkspace);
      assert.deepEqual(await rolesIn(created), { [userId]: "workspace_manager", [other]: "workspace_manager" });
    }));
}

it("gives a workspace created after the locks in the last step of the sign-in", () =>
  withSystemAdminProvider(52, ["platform"], async ({ resolve, apply, access }) => {
    const { ensureSystemAdminWorkspaceAccess } = require("../../apps/api/services/systemAdmin.js");
    const created = firstWorkspaceId();
    await apply(await resolve(), signInPool({ beforeLastAccess: () => createWorkspace(created) }));
    assert.deepEqual(await access(), everyWorkspace);
    assert.deepEqual(await rolesIn(created), {});
    // ensureInitialWorkspaceForUser() ends every sign-in with this call.
    await ensureSystemAdminWorkspaceAccess(pool, 52);
    assert.deepEqual(await rolesIn(created), { 52: "workspace_manager" });
  }));

it("ends a sign-in while someone else loses the role", () =>
  withSystemAdminProvider(53, ["platform"], async ({ workspaces }) => {
    const { ensureSystemAdminWorkspaceAccess } = require("../../apps/api/services/systemAdmin.js");
    await pool.query("INSERT INTO users(id, email) VALUES(54, 'person-54@example.test')");
    await createWorkspace(firstWorkspaceId());
    assert.equal(await setSystemAdminRole(54, true), null);
    await pool.query("UPDATE users SET is_admin = TRUE, is_admin_manual = TRUE WHERE id = 53");
    // Both need the same workspaces, and one of them is busy.
    const busy = await pool.connect();
    let ended;
    let removed;
    try {
      await busy.query("BEGIN");
      await busy.query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE", [workspaces.viewer]);
      ended = ensureSystemAdminWorkspaceAccess(pool, 53).then(() => null, (error) => error);
      await untilOneWaitsFor(busy);
      removed = setSystemAdminRole(54, false);
      await new Promise((resolve) => setTimeout(resolve, 200));
    } finally {
      await busy.query("ROLLBACK");
      busy.release();
    }
    assert.deepEqual(await Promise.all([ended, removed]), [null, null]);
    const { rows } = await pool.query(
      `SELECT (SELECT COUNT(*)::int FROM workspace_memberships WHERE user_id = 54) AS removed,
              (SELECT COUNT(*)::int FROM workspaces w WHERE NOT EXISTS (
                SELECT 1 FROM workspace_memberships m
                 WHERE m.user_id = 53 AND m.workspace_id = w.id AND m.role = 'workspace_manager')) AS missing`);
    assert.deepEqual(rows, [{ removed: 0, missing: 0 }]);
  }));

it("locks only the workspaces where the access of a system admin changes", () =>
  withSystemAdminProvider(55, ["platform", "team"], async ({ resolve, apply, workspaces }) => {
    const known = Object.values(workspaces);
    const lockedDuring = async (ids) => {
      let free;
      await apply(await resolve(), signInPool({ beforeLastAccess: async () => {
        free = (await pool.query("SELECT id FROM workspaces WHERE id = ANY($1) FOR UPDATE SKIP LOCKED", [ids])).rows;
      } }));
      return ids.filter((id) => !free.some((row) => row.id === id));
    };
    assert.deepEqual(await lockedDuring(known), known);
    assert.deepEqual(await lockedDuring(known), []);
    const created = firstWorkspaceId();
    await createWorkspace(created);
    assert.deepEqual(await lockedDuring([created, ...known]), [created]);
  }));

it("gives only mapped access when nothing grants the system admin role any more", () =>
  withSystemAdminProvider(36, ["team"], async ({ resolve, apply, access }) => {
    await pool.query("UPDATE users SET is_admin = TRUE, is_admin_manual = FALSE WHERE id = 36");
    await apply(await resolve());
    assert.deepEqual(await access(), mappedOnly);
  }));

function adminProviderRoutes(t, query = pool.query.bind(pool)) {
  const express = require("node:module").createRequire(require.resolve("../../apps/api/package.json"))("express");
  const apiPool = require("../../apps/api/db/database").pool;
  t.mock.method(apiPool, "connect", () => pool.connect());
  t.mock.method(apiPool, "query", query);
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    req.isAuthenticated = () => true;
    req.user = { id: 1, auth_method: "local", email_verified: true };
    next();
  });
  app.use(require("../../apps/api/routes/sso-providers"));
  return require("supertest")(app);
}

function useTestKeyring(t) {
  const previous = process.env.SSO_SECRETS_KEYRING;
  const previousFile = process.env.SSO_SECRETS_KEYRING_FILE;
  delete process.env.SSO_SECRETS_KEYRING_FILE;
  process.env.SSO_SECRETS_KEYRING = JSON.stringify({ primary: "test", keys: { test: Buffer.alloc(32, 1).toString("base64") } });
  const { _resetKeyringForTests } = require("../../apps/api/sso/secrets-keyring");
  _resetKeyringForTests(null);
  t.after(() => {
    if (previous === undefined) delete process.env.SSO_SECRETS_KEYRING;
    else process.env.SSO_SECRETS_KEYRING = previous;
    if (previousFile !== undefined) process.env.SSO_SECRETS_KEYRING_FILE = previousFile;
    _resetKeyringForTests(null);
  });
}

const providersPath = "/api/admin/sso/providers";

it("audits provider administration with a numeric slug as metadata", async (t) => {
  useTestKeyring(t);
  const api = adminProviderRoutes(t);
  const slug = "2147483649";
  const path = providersPath + "/" + slug;
  await api.post(providersPath).send({ slug, type: "saml", config: saml }).expect(201);
  await api.put(path).send({ displayName: "Numeric provider" }).expect(200);
  const tested = await api.post(path + "/test").expect(200);
  assert.ok(tested.body.checks.length > 0);
  await api.delete(path).expect(200);

  const { rows } = await pool.query(
    `SELECT action, target_id FROM audit_events
       WHERE target_type = 'sso_provider' AND metadata->>'slug' = $1 ORDER BY id`,
    [slug],
  );
  assert.deepEqual(rows, ["CREATED", "UPDATED", "TESTED", "DELETED"].map(
    (action) => ({ action: "SSO_PROVIDER_" + action, target_id: null }),
  ));
});

async function mutationSnapshot(slug) {
  const { rows } = await pool.query(`
    SELECT (SELECT to_jsonb(p) FROM sso_providers p WHERE p.slug = $1) AS provider,
           (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.secret_name) FROM sso_provider_secrets s
              JOIN sso_providers p ON p.id = s.provider_id WHERE p.slug = $1) AS secrets,
           (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.cache_key) FROM saml_request_cache c WHERE c.provider_slug = $1) AS cache,
           (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM audit_events a WHERE a.metadata->>'slug' = $1) AS audits,
           sso_config_version FROM system_settings WHERE id = 1`, [slug]);
  return rows[0];
}

it("rolls back provider, secrets, cache, config version and audit events together", async (t) => {
  useTestKeyring(t);
  const api = adminProviderRoutes(t);
  const slug = "audit-rollback";
  const path = providersPath + "/" + slug;
  const create = { slug, type: "oidc", config: oidc };
  const secret = { client_secret: "test-secret" };
  await pool.query("UPDATE sso_providers SET enabled = FALSE");

  async function rejectedAudit(action, send) {
    const beforeMutation = await mutationSnapshot(slug);
    await pool.query(`ALTER TABLE audit_events ADD CONSTRAINT test_reject_audit CHECK (action <> '${action}') NOT VALID`);
    try {
      const response = await send().expect(500);
      assert.deepEqual(response.body, { error: "SSO request failed." });
      assert.deepEqual(await mutationSnapshot(slug), beforeMutation);
    } finally {
      await pool.query("ALTER TABLE audit_events DROP CONSTRAINT test_reject_audit");
    }
  }

  await rejectedAudit("SSO_PROVIDER_CREATED", () => api.post(providersPath).send(create));
  await rejectedAudit("SSO_PROVIDER_SECRET_SET", () => api.post(providersPath).send({ ...create, secrets: secret }));
  await api.post(providersPath).send({ ...create, enabled: true, secrets: secret }).expect(201);
  await pool.query("INSERT INTO saml_request_cache (provider_slug,cache_key,cache_value) VALUES ($1,'cache-key','test-value')", [slug]);
  await rejectedAudit("SSO_PROVIDER_UPDATED", () => api.put(path).send({ displayName: "Updated" }));
  await rejectedAudit("SSO_PROVIDER_DISABLED", () => api.put(path).send({ enabled: false }));
  await rejectedAudit("SSO_PROVIDER_SECRET_SET", () => api.put(path).send({ secrets: { client_secret: "replacement" } }));
  await rejectedAudit("SSO_PROVIDER_SECRET_CLEARED", () => api.put(path).send({ clearSecrets: ["client_secret"] }));
  await rejectedAudit("SSO_PROVIDER_DELETED", () => api.delete(path));
  await api.delete(path).expect(200);
});

it("previews and retires an in-use provider with explicit cleanup and an independent local admin", async (t) => {
  const api = adminProviderRoutes(t);
  const slug = "retire";
  const path = providersPath + "/" + slug;
  const workspace = randomUUID();
  await registry.createProvider(pool, { type: "oidc", slug, config: oidc });
  await pool.query("INSERT INTO workspaces VALUES ($1, 1)", [workspace]);
  await pool.query(`
    INSERT INTO users (id, is_admin, auth_method, password_hash, email_verified, email)
    VALUES (4, TRUE, 'sso', '$2b$12$' || repeat('A', 53), TRUE, 'sso-admin@example.test')
  `);
  await pool.query("INSERT INTO sso_system_admin_grants (user_id, provider_slug) VALUES (4, $1)", [slug]);
  await pool.query("INSERT INTO external_identities (user_id, provider_slug, protocol, subject_id) VALUES (4, $1, 'oidc', 'subject')", [slug]);
  await pool.query(`
    INSERT INTO workspace_memberships (user_id, workspace_id, role, source, source_provider_slug)
    VALUES (4, $1, 'viewer', 'sso', $2)
  `, [workspace, slug]);
  const [createdWorkspace, raisedWorkspace] = [randomUUID(), randomUUID()];
  await pool.query("INSERT INTO workspaces VALUES ($1, 1), ($2, 1)", [createdWorkspace, raisedWorkspace]);
  await pool.query(`
    INSERT INTO workspace_memberships (user_id, workspace_id, role, system_admin_grant)
    VALUES (4, $1, 'workspace_manager', 'created'), (4, $2, 'workspace_manager', 'raised')
  `, [createdWorkspace, raisedWorkspace]);
  await pool.query(
    "INSERT INTO workspace_memberships (user_id, workspace_id, role, invited_by) VALUES (1, $1, 'workspace_manager', 4)",
    [createdWorkspace]);
  const preview = await api.post(path + "/impact").send({ delete: true }).expect(200);
  assert.deepEqual(preview.body.dependency_counts, {
    identities_count: 1, memberships_count: 1, group_mappings_count: 0, admin_grants_count: 1,
  });
  assert.equal(preview.body.has_usable_local_admin, true);
  await api.delete(path).expect(409);
  await api.delete(path).query({ confirmRetirement: "true", membershipPolicy: "convert-to-manual" }).expect(409);
  const confirm = { confirmRetirement: "true", membershipPolicy: "convert-to-manual", identityPolicy: "archive" };
  await pool.query("UPDATE users SET email_verified = FALSE WHERE id = 1");
  const blocked = await api.delete(path).query(confirm).expect(409);
  assert.equal(blocked.body.code, "last_login_method");
  assert.equal((await registry.countDependencies(pool, slug)).identities_count, 1);
  await pool.query("UPDATE users SET email_verified = TRUE WHERE id = 1");
  await api.delete(path).query(confirm).expect(200);
  assert.equal(await registry.getProvider(pool, slug), null);
  assert.equal((await pool.query("SELECT is_admin FROM users WHERE id = 4")).rows[0].is_admin, false);
  assert.deepEqual((await pool.query(
    `SELECT e.actor_user_id, e.target_id, e.metadata, e.xmin = u.xmin AS same_transaction
       FROM audit_events e JOIN users u ON u.id = e.subject_user_id
      WHERE e.action = 'SYSTEM_ADMIN_CHANGED' AND u.id = 4`)).rows, [{
    actor_user_id: 1, target_id: 4, same_transaction: true,
    metadata: { is_admin: false, workspaces_removed: 1, workspaces_lowered: 1, workspaces_to_review: 0 },
  }]);
  assert.deepEqual((await pool.query(
    "SELECT workspace_id, role, source, source_provider_slug FROM workspace_memberships WHERE user_id = 4 ORDER BY workspace_id")).rows,
  [workspace, raisedWorkspace].sort().map((id) => ({ workspace_id: id, role: "viewer", source: "manual", source_provider_slug: null })));
  // The person they invited keeps their access.
  assert.deepEqual((await pool.query(
    "SELECT user_id, role, invited_by FROM workspace_memberships WHERE workspace_id = $1", [createdWorkspace])).rows,
  [{ user_id: 1, role: "workspace_manager", invited_by: 4 }]);
  assert.equal((await pool.query(
    "SELECT actor_user_id FROM audit_events WHERE action = 'MEMBER_REMOVED' AND workspace_id = $1", [createdWorkspace])).rows[0].actor_user_id, 1);
  assert.equal((await pool.query("SELECT 1 FROM sso_deleted_external_identities_archive WHERE provider_slug = $1 AND deleted_by = 1", [slug])).rowCount, 1);
});

it("does not report a lost role when another provider still grants it", async () => {
  const slug = "temporary-grant";
  const retained = "retained-grant";
  await registry.createProvider(pool, { type: "oidc", slug, config: oidc });
  await registry.createProvider(pool, { type: "oidc", slug: retained, config: oidc });
  await pool.query("INSERT INTO users (id, is_admin, auth_method, email) VALUES (74, TRUE, 'sso', 'retained@example.test')");
  await pool.query("INSERT INTO sso_system_admin_grants (user_id, provider_slug) VALUES (74, $1), (74, $2)", [slug, retained]);
  await registry.deleteProvider(pool, slug, { userId: 1, confirmRetirement: true });
  assert.equal((await pool.query("SELECT is_admin FROM users WHERE id = 74")).rows[0].is_admin, true);
  assert.equal((await pool.query(
    "SELECT 1 FROM audit_events WHERE action = 'SYSTEM_ADMIN_CHANGED' AND subject_user_id = 74")).rowCount, 0);
});

it("retires a provider while one of its system admins signs in", async () => {
  const { ensureSystemAdminWorkspaceAccess } = require("../../apps/api/services/systemAdmin.js");
  const slug = "retire-sign-in";
  const workspaces = [randomUUID(), randomUUID()];
  await registry.createProvider(pool, { type: "oidc", slug, config: oidc });
  await pool.query("INSERT INTO workspaces VALUES ($1, 1), ($2, 1)", workspaces);
  await pool.query(
    "INSERT INTO users (id, is_admin, auth_method, email) VALUES (5, TRUE, 'sso', 'signing-in@example.test')");
  await pool.query("INSERT INTO sso_system_admin_grants (user_id, provider_slug) VALUES (5, $1)", [slug]);
  await pool.query(
    `INSERT INTO workspace_memberships (user_id, workspace_id, role, source, source_provider_slug, system_admin_grant)
     SELECT 5, id, 'workspace_manager', 'sso', $2, 'created' FROM UNNEST($1::uuid[]) AS id`, [workspaces, slug]);
  const signIn = await pool.connect();
  let retirement;
  try {
    const { rows: [{ pid }] } = await signIn.query("SELECT pg_backend_pid() AS pid");
    await signIn.query("BEGIN");
    // The sign-in holds the person, then reaches their memberships.
    await signIn.query("SELECT id FROM users WHERE id = 5 FOR SHARE");
    retirement = registry.deleteProvider(pool, slug, {
      userId: 1, confirmRetirement: true, membershipPolicy: "convert-to-manual", identityPolicy: "drop",
    }).then(() => null, (error) => error);
    let waiting = false;
    for (let attempt = 0; attempt < 100 && !waiting; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      waiting = (await pool.query(
        "SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))", [pid])).rowCount > 0;
    }
    assert.equal(waiting, true, "the retirement must wait for the sign-in");
    await ensureSystemAdminWorkspaceAccess(signIn, 5);
    await signIn.query("COMMIT");
  } finally {
    signIn.release();
  }
  assert.equal(await retirement, null);
  assert.equal((await pool.query("SELECT 1 FROM workspace_memberships WHERE user_id = 5")).rowCount, 0);
});

it("retires a provider while a workspace is being deleted", async () => {
  const slug = "retire-deletion";
  const workspaces = [randomUUID(), randomUUID()];
  await registry.createProvider(pool, { type: "oidc", slug, config: oidc });
  await pool.query("INSERT INTO workspaces VALUES ($1, 1), ($2, 1)", workspaces);
  await pool.query("INSERT INTO users (id, is_admin, auth_method, email) VALUES (6, TRUE, 'sso', 'retired@example.test')");
  await pool.query("INSERT INTO sso_system_admin_grants (user_id, provider_slug) VALUES (6, $1)", [slug]);
  await pool.query(
    `INSERT INTO workspace_memberships (user_id, workspace_id, role, source, source_provider_slug, system_admin_grant)
     SELECT 6, id, 'workspace_manager', 'sso', $2, 'created' FROM UNNEST($1::uuid[]) AS id`, [workspaces, slug]);
  await whileDeletingWorkspace(workspaces[0], () => registry.deleteProvider(pool, slug, {
    userId: 1, confirmRetirement: true, membershipPolicy: "convert-to-manual", identityPolicy: "drop",
  }));
  assert.equal((await pool.query("SELECT 1 FROM workspace_memberships WHERE user_id = 6")).rowCount, 0);
});

it("returns the committed provider and bounded warnings when post-commit status is unavailable", async (t) => {
  useTestKeyring(t);
  let failQuery = "SELECT enabled FROM sso_providers";
  const api = adminProviderRoutes(t, (sql, params) => {
    if (failQuery && sql.includes(failQuery)) throw new Error("private diagnostic text");
    return pool.query(sql, params);
  });
  const slug = "audit-result";
  const path = providersPath + "/" + slug;
  const secret = "fixture-password";
  const status = require("../../apps/api/sso/sso-runtime-status");
  status.setProviderRuntimeStatus(slug, { registered: true, appliedConfigVersion: 1 });
  t.after(() => status.removeProviderRuntimeStatus(slug));
  function checkWarning(response) {
    assert.deepEqual(response.body.sso_reload_warnings.map((warning) => warning.code), ["reload_failed"]);
    assert.doesNotMatch(JSON.stringify(response.body), /private diagnostic text|fixture-password/);
    if (response.body.runtime) {
      assert.equal(response.body.runtime.signInReady, false);
      assert.equal(response.body.runtime.appliedConfigVersion, null);
    }
  }
  const created = await api.post(providersPath).send({ slug, type: "oidc", enabled: true, config: oidc, secrets: { client_secret: secret } }).expect(201);
  checkWarning(created);
  assert.deepEqual(created.body.secrets_set, ["client_secret"]);
  const duplicate = await api.post(providersPath).send({ slug, type: "oidc", config: oidc }).expect(409);
  assert.equal(duplicate.body.code, "23505");

  failQuery = "FROM sso_providers WHERE slug = $1";
  const updated = await api.put(path).send({ displayName: "Renamed provider" }).expect(200);
  checkWarning(updated);
  assert.equal(updated.body.displayName, "Renamed provider");

  failQuery = null;
  const disabled = await api.put(path).send({ enabled: false, clearSecrets: ["client_secret", "absent"] }).expect(200);
  assert.deepEqual(disabled.body.secrets_set, []);
  assert.equal(disabled.body.sso_reload_warnings, undefined);

  const reload = require("../../apps/api/sso/reload-strategies");
  reload.configureSsoStrategyReload({ pool: { query: async () => { throw new Error("private diagnostic text"); } } });
  t.after(() => reload._resetReloadContextForTests());
  const removed = await api.delete(path).expect(200);
  checkWarning(removed);
  assert.equal(removed.body.ok, true);
  const final = await mutationSnapshot(slug);
  assert.equal(final.provider, null);
  assert.deepEqual(final.audits.map((event) => event.action), [
    "SSO_PROVIDER_CREATED", "SSO_PROVIDER_SECRET_SET", "SSO_PROVIDER_UPDATED", "SSO_PROVIDER_DISABLED",
    "SSO_PROVIDER_SECRET_CLEARED", "SSO_PROVIDER_DELETED",
  ]);
  assert.deepEqual(final.audits.filter((event) => event.action.startsWith("SSO_PROVIDER_SECRET_"))
    .map((event) => event.metadata.secret_name), ["client_secret", "client_secret"]);
  assert.doesNotMatch(JSON.stringify(final.audits), /fixture-password|private diagnostic text/);
});

it("withdraws only a manifest-managed SAML encryption certificate when omitted", async () => {
  const slug = "encryption-rotation";
  const signing = generateSelfSignedCert().certPem;
  const entry = { slug, type: "saml", config: { ...saml, signing_cert: signing } };
  const encryption = generateSelfSignedCert().certPem;
  const rotated = generateSelfSignedCert().certPem;
  const read = () => registry.getProvider(pool, slug);
  await upsertManifestProvider(pool, {
    ...entry, config: { ...entry.config, decryption_cert: encryption },
  });
  assert.ok((await read()).locked_fields.includes("config.decryption_cert"));
  await assert.rejects(
    registry.updateProvider(pool, slug, { config: { decryption_cert: "" } }),
    { code: "field_locked" },
  );
  await upsertManifestProvider(pool, entry);
  const withdrawn = await read();
  assert.equal(Object.hasOwn(withdrawn.config, "decryption_cert"), false);
  assert.equal(withdrawn.config.signing_cert, signing);
  assert.ok(!withdrawn.locked_fields.includes("config.decryption_cert"));

  await registry.updateProvider(pool, slug, { config: { decryption_cert: rotated } });
  await upsertManifestProvider(pool, entry);
  assert.equal((await read()).config.decryption_cert, rotated);
  await upsertManifestProvider(pool, { ...entry, config: { ...entry.config, decryption_cert: encryption } });
  await upsertManifestProvider(pool, { ...entry, config: { ...entry.config, decryption_cert: rotated } });
  const updated = await read();
  assert.equal(updated.config.decryption_cert, rotated);
  assert.ok(updated.locked_fields.includes("config.decryption_cert"));
});

it("preserves saved provider policy when the manifest omits it", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "sso-bootstrap-policy-"));
  const manifestPath = join(dir, "providers.json");
  const previous = process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
  process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = manifestPath;
  t.after(async () => {
    if (previous === undefined) delete process.env.SSO_PROVIDERS_BOOTSTRAP_FILE;
    else process.env.SSO_PROVIDERS_BOOTSTRAP_FILE = previous;
    await rm(dir, { recursive: true, force: true });
  });

  const slug = "saved-provider-policy";
  const entry = { slug, type: "oidc", config: oidc };
  const claimMapping = { email: "work_email" };
  const security = { strict_membership_sync: true, pkce: true };
  await registry.createProvider(pool, {
    ...entry,
    claim_mapping: claimMapping,
    security,
  });

  await writeFile(manifestPath, JSON.stringify({ providers: [entry] }));
  await reconcileSsoProvidersFromEnv(pool, { logger: {} });
  const preserved = await registry.getProvider(pool, slug);
  assert.deepEqual(preserved.claim_mapping, claimMapping);
  assert.deepEqual(preserved.security, security);

  const override = { ...entry, security: { strict_membership_sync: false } };
  await writeFile(manifestPath, JSON.stringify({ providers: [override] }));
  await reconcileSsoProvidersFromEnv(pool, { logger: {} });
  const changed = await registry.getProvider(pool, slug);
  assert.deepEqual(changed.claim_mapping, claimMapping);
  assert.deepEqual(changed.security, { strict_membership_sync: false, pkce: true });

  const clear = { ...entry, claim_mapping: {}, security: {} };
  await writeFile(manifestPath, JSON.stringify({ providers: [clear] }));
  await reconcileSsoProvidersFromEnv(pool, { logger: {} });
  const cleared = await registry.getProvider(pool, slug);
  assert.deepEqual(cleared.claim_mapping, {});
  assert.deepEqual(cleared.security, { pkce: true });
});
