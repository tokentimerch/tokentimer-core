"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { randomUUID } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const { seedCertOpsUpgrade, snapshotCertOpsUpgrade, assertCertOpsUpgradePreserved } = require("../helpers/release-upgrade-certops.cjs");
const {
  createReleaseIdentity, linkArchivedWorkspacePackages, withReleaseApi, assertReleaseLogin, snapshotReleaseIdentity,
} = require("../helpers/release-upgrade-identity.cjs");
const { seedOwnership, assertOwnership, assertDeletion, assertTotpRecovery } = require("../helpers/release-upgrade-ownership.cjs");
const { seedMachineCredentials, assertMachineCredentials } = require("../helpers/release-upgrade-machine.cjs");
const {
  startReleaseOidcIdp, seedOidcProvider, assertOidcContinuity, captureSsoMemberships, assertSsoMembershipsPreserved,
  assertSsoMembershipGuard,
} = require("../helpers/release-upgrade-sso.cjs");
const { startReleaseSaml, seedReleaseSaml, assertSamlContinuity, switchProvider } = require("../helpers/release-upgrade-saml.cjs");
const { seedIntegrationCredential, assertWorkerContinuity } = require("../helpers/release-upgrade-integration.cjs");
const qualificationPlan = require("../fixtures/release-upgrade-qualification.json");
const { currentSchemaVersion, qualificationFingerprint, verifyEvidence } = require("../../scripts/verify-release-upgrade-evidence.cjs");

// Require the client and docker exec to reach the same Postgres instance and
// database. Both migration and backup assume exclusive ownership of it.
const databaseIdentity = "SELECT concat(system_identifier, ':', current_database(), ':', extract(epoch FROM pg_postmaster_start_time())) AS identity FROM pg_control_system()";
const readLedger = async client => (await client.query(
  "SELECT to_jsonb(m) AS value FROM migrations m ORDER BY version",
)).rows.map(row => row.value);

async function assertMigrationReentry(client, migrate, root, prior) {
  // v67 revalidates this table even from an already recorded ledger entry.
  // Hold a real conflicting PostgreSQL lock until the child hits lock_timeout.
  await client.query("BEGIN");
  try {
    await client.query("LOCK TABLE auto_sync_configs IN SHARE UPDATE EXCLUSIVE MODE");
    const attempt = migrate(root, { PGOPTIONS: "-c lock_timeout=750ms" });
    assert.equal(attempt.status, 1, "Migration must exit unsuccessfully while revalidation is blocked");
    assert.match(attempt.stdout, /Migration 67 already executed/);
    assert.match(attempt.stdout + attempt.stderr, /canceling statement due to lock timeout/);
  } finally {
    await client.query("ROLLBACK");
  }
  assert.deepEqual(await readLedger(client), prior, "Interrupted revalidation rewrote the published ledger");
}

// Seed on published source, migrate and replay in place, then restore the
// pre-upgrade dump into a separate database and boot the published runtime.
// Release acceptance uses the migration and restore path by default. Receipt
// generation adds live API, worker, identity-provider and credential checks.
test("published Core data and migration history survive upgrade, replay and restore", { timeout: 240000 }, async () => {
  assert.equal(process.env.TT_RELEASE_UPGRADE_DISPOSABLE,"1","Explicit disposable database required");
  assert.match(process.env.DB_NAME || "",/^core_published_upgrade.*_test$/,"Owned release-upgrade database required");
  const baselineTag = process.env.TT_RELEASE_UPGRADE_BASE_TAG || "";
  const baselineCommit = process.env.TT_RELEASE_UPGRADE_BASE_SHA || "";
  assert.match(baselineTag, /^v\d+\.\d+\.\d+$/, "Published stable Core baseline tag required");
  assert.match(baselineCommit, /^[a-f0-9]{40}$/, "Exact published Core baseline commit required");
  const baselineVersion = baselineTag.slice(1);
  const { Client } = require("pg");
  const root = path.resolve(__dirname,"../..");
  const container = process.env.TT_RELEASE_UPGRADE_PG_CONTAINER;
  assert.match(container || "",/^(?:[0-9a-f]{64}|tt-release-accept-pg-[a-z0-9-]+)$/,"Owned PostgreSQL service container required");
  const { DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD } = process.env;
  assert.equal(DB_HOST, "127.0.0.1", "Use a loopback disposable PostgreSQL service");
  assert.ok(Number(DB_PORT) > 0 && DB_USER && DB_PASSWORD, "Explicit disposable PostgreSQL credentials and port required");
  const reportPath = process.env.TT_RELEASE_UPGRADE_REPORT;
  const harnessSha256 = reportPath ? qualificationFingerprint() : undefined;
  const pathId = process.env.TT_RELEASE_UPGRADE_PATH_ID;
  const planned = qualificationPlan.paths.find(path => path.id === pathId);
  if (reportPath) assert.ok(planned, "Select a registered qualification path with TT_RELEASE_UPGRADE_PATH_ID");
  const databaseConfig = { host: DB_HOST, port: Number(DB_PORT), database: DB_NAME, user: DB_USER, password: DB_PASSWORD, ssl: false };
  const client = new Client(databaseConfig);
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(),"tt-core-published-upgrade-"));
  const env = {
    SystemRoot: process.env.SystemRoot,
    PATH: process.env.PATH,
    NODE_PATH: [path.join(root, "apps/api/node_modules"), path.join(root, "node_modules")].join(path.delimiter),
    NODE_ENV: "test",
    DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD,
  };
  let evidence;
  let activeScenario;
  function beginScenario(id) { if (evidence) activeScenario = id; }
  function finishScenario() {
    if (!evidence || !activeScenario) return;
    evidence.scenarios.find(result => result.id === activeScenario).status = "PASS";
    activeScenario = undefined;
  }
  const restoreDatabase = `core_published_restore_${randomUUID().replaceAll("-", "")}_test`;
  let restoreCreated = false;
  let oidcIdp;
  let samlIdp;
  let failure;
  const execute = (command,args) => {
    const result=spawnSync(command,args,{cwd:root,encoding:"utf8",timeout:120000,maxBuffer:16*1024*1024});
    assert.equal(result.status,0,`${command} failed: ${(result.stderr || result.stdout || String(result.error)).slice(-3000)}`);
    return result.stdout.trim();
  };
  const migrate = (directory, extraEnv = {}) => spawnSync(
    process.execPath, [path.join(directory, "apps/api/migrations/migrate.js")],
    { cwd: directory, env: { ...env, ...extraEnv }, encoding: "utf8", timeout: 90000, maxBuffer: 8 * 1024 * 1024 },
  );
  const migrateSuccessfully = directory => {
    const result = migrate(directory);
    assert.equal(result.status, 0, `Migration failed: ${(result.stderr || result.stdout || String(result.error)).slice(-3000)}`);
  };
  try {
    await client.connect();
    const inContainer = execute("docker", ["exec", container, "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-U", DB_USER, "-d", DB_NAME, "-c", databaseIdentity]);
    assert.equal((await client.query(databaseIdentity)).rows[0].identity, inContainer, "Migration and backup must target the same owned PostgreSQL service");
    assert.equal((await client.query("SELECT count(*)::int AS count FROM pg_tables WHERE schemaname='public'")).rows[0].count, 0, "Use a fresh owned database");
    assert.equal(execute("git", ["rev-parse", `${baselineTag}^{commit}`]), baselineCommit, "Baseline tag and commit differ");
    const sourceFiles = ["apps/api", "packages"];
    let identity;
    let identityBefore;
    let userId;
    let ownership;
    let machine;
    let oidc;
    let saml;
    let integration;
    const verifySaml = async (scenario, directory, runtimeEnv, database) => {
      beginScenario(scenario);
      await withReleaseApi(directory, runtimeEnv, identity, false,
        url => assertSamlContinuity(database, url, identity, samlIdp, saml, ownership.privateWorkspaces[0]),
        { publicOrigin: samlIdp.publicUrl });
      finishScenario();
    };
    if (reportPath) {
      assert.ok(!fs.existsSync(path.join(root, ".env")), "Use the isolated rehearsal worktree without a local .env file");
      sourceFiles.push("apps/worker", "package.json", "contracts.manifest.json", "pnpm-lock.yaml", "scripts/load-root-env.js");
      const postgresVersion = (await client.query("SHOW server_version")).rows[0].server_version;
      // Compare local image IDs. A registry manifest digest can differ
      // from the local image ID, including for images in a platform index.
      const containerImage = execute("docker", ["container", "inspect", "--format", "{{.Image}}", container]);
      const pinnedImage = execute("docker", ["image", "inspect", "--format", "{{.Id}}", `postgres@${planned.postgresImage}`]);
      assert.match(pinnedImage, /^sha256:[a-f0-9]{64}$/);
      assert.equal(containerImage, pinnedImage, "PostgreSQL container does not use the pinned image");
      evidence = {
        id: planned.id,
        baseline: { tag: baselineTag, commit: baselineCommit },
        candidate: { version: require("../../package.json").version, commit: execute("git", ["rev-parse", `${planned.candidate.commit}^{commit}`]) },
        postgresMajor: Math.floor(Number((await client.query("SHOW server_version_num")).rows[0].server_version_num) / 10000),
        postgresVersion,
        postgresImage: planned.postgresImage,
        samlIdpImage: planned.samlIdpImage,
        scope: "core-source-and-logical-restore",
        scenarios: [...planned.scenarios, ...planned.continuityScenarios, ...planned.samlScenarios].map(id => ({ id, status: "NOT RUN" })),
      };
      assert.deepEqual(evidence.baseline, planned.baseline);
      assert.deepEqual(evidence.candidate, planned.candidate);
      assert.equal(evidence.postgresMajor, planned.postgresMajor);
      assert.equal(evidence.postgresVersion, planned.postgresVersion);
      assert.equal(execute("git", ["status", "--porcelain", "--untracked-files=all", "--", ...sourceFiles]), "", "Qualification requires a clean candidate runtime tree");
      assert.equal(execute("git", ["diff", "--name-only", planned.candidate.commit, "--", ...sourceFiles]), "", "Runtime tree differs from the pinned qualification candidate");
      assert.equal(execute("git", ["rev-parse", `${planned.candidate.commit}:pnpm-lock.yaml`]),
        execute("git", ["rev-parse", `${baselineCommit}:pnpm-lock.yaml`]), "Archived source API requires an identical lockfile");
    }
    // Use an immutable published tree so current helpers cannot accidentally
    // seed historical state through the candidate runtime.
    const publishedArchive = path.join(temporary, "published.tar");
    execute("git", ["archive", "--format=tar", `--output=${publishedArchive}`, baselineCommit, ...sourceFiles]);
    execute("tar", ["-xf", publishedArchive, "-C", temporary]);
    if (evidence) linkArchivedWorkspacePackages(temporary, root);
    migrateSuccessfully(temporary);
    if (evidence) {
      beginScenario("baseline-login");
      identity = createReleaseIdentity();
      oidcIdp = await startReleaseOidcIdp();
      await withReleaseApi(temporary, env, identity, true, async url => {
        userId = await assertReleaseLogin(url, identity);
        finishScenario();
        beginScenario("baseline-identity-ownership");
        const initial = await snapshotReleaseIdentity(client, userId);
        ownership = await seedOwnership(client, url, identity, initial);
        const sessions = await assertOwnership(client, url, ownership, identity);
        finishScenario();
        beginScenario("baseline-oidc");
        oidc = await seedOidcProvider(client, sessions.admin, oidcIdp, ownership.shared);
        await assertOidcContinuity(client, url, oidcIdp, oidc, ownership.privateWorkspaces[0]);
        finishScenario();
        beginScenario("baseline-machine-credentials");
        machine = await seedMachineCredentials(url, ownership.shared, sessions);
        await assertMachineCredentials(client, url, sessions, machine, ownership.privateWorkspaces[0]);
        finishScenario();
        beginScenario("baseline-stored-integration");
        integration = await seedIntegrationCredential(client, sessions.admin, ownership.shared);
        await assertWorkerContinuity(temporary, env, client, integration, identity.sessionSecret);
        finishScenario();
        beginScenario("baseline-saml");
        samlIdp = await startReleaseSaml(url, temporary, evidence.samlIdpImage);
        saml = await seedReleaseSaml(client, sessions.admin, samlIdp, ownership.shared, oidc.providerSlug);
      });
      await verifySaml("baseline-saml", temporary, env, client);
      identityBefore = await snapshotReleaseIdentity(client, userId);
      assert.equal(identityBefore.role, "admin");
      assert.equal(identityBefore.is_admin, true);
      assert.equal(identityBefore.is_personal_default, false);
      assert.equal(identityBefore.created_by, userId);
      assert.equal(identityBefore.auth_method, "local");
    }
    const prior = await readLedger(client);
    assert.ok(prior.length>0,"Published migration ledger absent");
    const fixture = await seedCertOpsUpgrade(client, baselineVersion);
    const before = await snapshotCertOpsUpgrade(client,fixture);
    // Compare both providers at the backup checkpoint with SAML active and
    // OIDC disabled. Capture the grants before the candidate can repair them.
    const historicalMemberships = evidence ? await captureSsoMemberships(client, [oidc, saml]) : undefined;
    // Keep the logical dump in memory because the test state includes credentials.
    const backup = spawnSync("docker", ["exec", container, "pg_dump", "--username", DB_USER, "--format=custom", DB_NAME], {
      timeout: 60000, maxBuffer: 32 * 1024 * 1024,
    });
    assert.equal(backup.status, 0, "Pre-upgrade disposable database backup failed");
    assert.ok(backup.stdout.length > 0, "Pre-upgrade backup was empty");
    if (evidence) {
      beginScenario("migration-reentry");
      // Release the injected lock after a failed attempt. The successful
      // upgrade below must re-enter from the intact historical ledger.
      await assertMigrationReentry(client, migrate, root, prior);
      finishScenario();
    }
    beginScenario("upgrade");
    migrateSuccessfully(root);
    if (evidence) await assertSsoMembershipsPreserved(client, historicalMemberships, "candidate migration");
    const preserved = await assertCertOpsUpgradePreserved(client,fixture,before);
    const versions=prior.map(row=>row.version);
    assert.deepEqual((await client.query("SELECT to_jsonb(m) AS value FROM migrations m WHERE version=ANY($1::int[]) ORDER BY version",[versions])).rows.map(row=>row.value),prior,"Published ledger entries or timestamps changed");
    const upgraded=await readLedger(client);
    assert.ok(upgraded.length>=prior.length);
    if (evidence) {
      const added = upgraded.filter(row => !versions.includes(row.version));
      assert.deepEqual(added.map(({ version, name }) => [version, name]), planned.expectedMigrations,
        "Added migration identities differ from the selected path");
      const settings = await client.query("SELECT weekly_digest_day FROM workspace_settings WHERE workspace_id=$1",
        [identityBefore.workspace_id]);
      assert.deepEqual(settings.rows, [{ weekly_digest_day: 1 }], "Existing workspace should receive the Monday digest default");
      const job = await client.query("SELECT approval_authority FROM certificate_jobs WHERE id=$1", [fixture.jobId]);
      assert.deepEqual(job.rows, [{ approval_authority: null }], "Historical job should receive no new approval authority");
    }
    finishScenario();
    beginScenario("replay");
    migrateSuccessfully(root);
    if (evidence) await assertSsoMembershipsPreserved(client, historicalMemberships, "candidate migration replay");
    await assertCertOpsUpgradePreserved(client,fixture,before);
    assert.deepEqual(await readLedger(client),upgraded,"Migration replay changed ledger");
    finishScenario();
    if (evidence) {
      await verifySaml("candidate-saml", root, env, client);
      beginScenario("candidate-login");
      await withReleaseApi(root, env, identity, false, async url => {
        assert.equal(await assertReleaseLogin(url, identity), userId);
        assert.deepEqual(await snapshotReleaseIdentity(client, userId), identityBefore);
        assert.deepEqual(await readLedger(client), upgraded, "Candidate startup changed the replayed ledger");
        finishScenario();
        beginScenario("candidate-identity-ownership");
        const sessions = await assertOwnership(client, url, ownership, identity);
        await assertTotpRecovery(url, ownership.viewer);
        await assertDeletion(client, url, ownership, ownership.removable);
        finishScenario();
        beginScenario("candidate-oidc");
        await switchProvider(sessions.admin, saml.providerSlug, oidc.providerSlug);
        await assertOidcContinuity(client, url, oidcIdp, oidc, ownership.privateWorkspaces[0]);
        finishScenario();
        beginScenario("candidate-machine-credentials");
        await assertMachineCredentials(client, url, sessions, machine, ownership.privateWorkspaces[0], { rotateRefreshToken: true });
        finishScenario();
        beginScenario("candidate-stored-integration");
        await assertWorkerContinuity(root, env, client, integration, identity.sessionSecret);
        finishScenario();
      });
    }
    beginScenario("restore-login");
    // Restore into a new database to keep the upgraded data and its ledger
    // independent. Use one transaction so a partial restore cannot qualify.
    await client.query(`CREATE DATABASE "${restoreDatabase}"`);
    restoreCreated = true;
    const restore = spawnSync("docker", [
      "exec", "-i", container, "pg_restore", "--username", DB_USER, "--dbname", restoreDatabase,
      "--single-transaction", "--no-owner", "--no-privileges",
    ], { input: backup.stdout, timeout: 120000, maxBuffer: 8 * 1024 * 1024 });
    assert.equal(restore.status, 0, "Pre-upgrade backup restore failed");
    const restored = new Client({ ...databaseConfig, database: restoreDatabase });
    try {
      await restored.connect();
      if (evidence) await assertSsoMembershipsPreserved(restored, historicalMemberships, "pre-upgrade backup restore");
      await assertCertOpsUpgradePreserved(restored,fixture,before);
      assert.deepEqual(await readLedger(restored),prior,"Restored backup does not retain exact published ledger");
      if (evidence) {
        const restoreEnv = { ...env, DB_NAME: restoreDatabase };
        await verifySaml("restore-saml", temporary, restoreEnv, restored);
        beginScenario("restore-login");
        await withReleaseApi(temporary, restoreEnv, identity, false, async url => {
          assert.equal(await assertReleaseLogin(url, identity), userId);
          assert.deepEqual(await snapshotReleaseIdentity(restored, userId), identityBefore);
          assert.deepEqual(await readLedger(restored), prior, "Baseline startup changed the restored ledger");
          finishScenario();
          beginScenario("restore-identity-ownership");
          const sessions = await assertOwnership(restored, url, ownership, identity);
          await assertTotpRecovery(url, ownership.viewer);
          await assertDeletion(restored, url, ownership, ownership.removable);
          finishScenario();
          beginScenario("restore-oidc");
          await switchProvider(sessions.admin, saml.providerSlug, oidc.providerSlug);
          const signIn = () => assertOidcContinuity(restored, url, oidcIdp, oidc, ownership.privateWorkspaces[0]);
          await signIn();
          await assertSsoMembershipGuard(restored, historicalMemberships, oidc, signIn);
          finishScenario();
          beginScenario("restore-machine-credentials");
          await assertMachineCredentials(restored, url, sessions, machine, ownership.privateWorkspaces[0], { rotateRefreshToken: true });
          finishScenario();
          beginScenario("restore-stored-integration");
          await assertWorkerContinuity(temporary, { ...env, DB_NAME: restoreDatabase }, restored, integration, identity.sessionSecret);
          finishScenario();
        });
      }
    } finally {
      await restored.end();
    }
    console.log(JSON.stringify({scope:"published Core migration source to candidate; synthetic persisted CertOps data",previous:baselineTag,previousCommit:baselineCommit,priorMigrations:prior.length,currentMigrations:upgraded.length,...preserved,replay:"passed",preupgradeBackupRestore:"passed"}));
  } catch (error) {
    failure = error;
    if (evidence && activeScenario) evidence.scenarios.find(result => result.id === activeScenario).status = "FAIL";
  } finally {
    const closeDatabase = async () => {
      try {
        if (restoreCreated) await client.query(`DROP DATABASE "${restoreDatabase}" WITH (FORCE)`);
      } finally {
        await client.end();
      }
    };
    const cleanup = await Promise.allSettled([oidcIdp?.close(), samlIdp?.close(), closeDatabase()]);
    const cleanupErrors = cleanup.filter(result => result.status === "rejected").map(result => result.reason);
    try {
      assert.equal(path.dirname(temporary), path.resolve(os.tmpdir()));
      assert.ok(path.basename(temporary).startsWith("tt-core-published-upgrade-"));
      fs.rmSync(temporary, { recursive: true, force: true });
    } catch (error) {
      cleanupErrors.push(error);
    }
    if (cleanupErrors.length) {
      failure = new AggregateError([...(failure ? [failure] : []), ...cleanupErrors], "Published upgrade rehearsal cleanup failed");
    }
  }
  if (evidence) {
    // Verify the allowlisted receipt after cleanup. Never overwrite existing
    // evidence or record the synthetic credentials used in the rehearsal.
    const report = {
      schemaVersion: currentSchemaVersion, harnessSha256, status: failure ? "FAIL" : "PASS",
      paths: [evidence], outsideSourceReceipt: qualificationPlan.outsideSourceReceipt,
    };
    if (!failure) verifyEvidence(report);
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n", { flag: "wx" });
  }
  if (failure) {
    const describeFailure = (error) => ({
      type: error?.constructor?.name || typeof error,
      code: /^[A-Z0-9_]{1,48}$/.test(error?.code || "") ? error.code : undefined,
      frames: typeof error?.stack === "string"
        ? error.stack.split("\n").slice(1).filter(line => /^\s+at /.test(line)).slice(0, 4)
        : [],
      ...(error instanceof AggregateError ? { errors: error.errors.map(describeFailure) } : {}),
      ...(error?.cause instanceof Error ? { cause: describeFailure(error.cause) } : {}),
    });
    console.error(JSON.stringify({ scenario: activeScenario || "setup-or-cleanup", ...describeFailure(failure) }));
    throw failure;
  }
});
