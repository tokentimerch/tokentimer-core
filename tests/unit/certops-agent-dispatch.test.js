"use strict";

const { describe, it, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { bindAuthenticatedAgent } = require("../../apps/api/services/certops/agentCredentialFence");
const {
  lockWorkspaceForCertOpsSideEffect,
  setWorkspaceCertOpsPauseState,
} = require("../../apps/api/services/certops/workspaceKillSwitch");
const FIXTURE_CREDENTIAL_HASH = "a".repeat(64);

const {
  CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
  CERTOPS_AGENT_COMPATIBILITY_BLOCKED,
  CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE,
  CERTOPS_AGENT_LEASE_INVALID,
  CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
  CERTOPS_AGENT_RESULT_NONCE_REJECTED,
  CERTOPS_AGENT_RESULT_STATUS_INVALID,
  CERTOPS_AGENT_SEQUENCE_REGRESSION,
  claimJobs: claimJobsImpl,
  enforceAgentSequence,
  ingestResult: ingestResultImpl,
  recordHeartbeat: recordHeartbeatImpl,
  registerAgent,
  renewJobLease: renewJobLeaseImpl,
  _test: dispatchTest,
} = require(
  path.resolve(__dirname, "../../apps/api/services/certops/agentDispatch.js"),
);
// These protocol unit fixtures start after authentication. Credential-fence
// behavior is exercised separately against a real concurrent database.
const passthroughFence = async () => {};
const wrap = (fn, fence = passthroughFence) => options => fn({ ...options,
  deps: { assertCurrentAgentCredential: fence, ...options.deps } });
const claimJobs = wrap(claimJobsImpl);
const recordHeartbeat = wrap(recordHeartbeatImpl);
const renewJobLease = wrap(renewJobLeaseImpl);
const ingestResult = wrap(ingestResultImpl, async ({ client, agent }) => client.query("SELECT id FROM certops_agents WHERE id = $1 FOR UPDATE", [agent.id]));
const {
  ENCRYPTION_VERSION,
  encryptRegistrationCredential,
  _test: cryptoTest,
} = require(
  path.resolve(
    __dirname,
    "../../apps/api/services/certops/registrationCredentialCrypto.js",
  ),
);

const WORKSPACE_A = "11111111-1111-4111-8111-111111111111";
const VALID_REGISTRATION_ENCRYPTION_KEY = "a".repeat(64);
const JOB_LOG_STREAM_CAPABILITY = "job-log-stream-v1";

function isAgentLogSavepointSql(trimmed) {
  return (
    trimmed.startsWith("SAVEPOINT") ||
    trimmed.startsWith("RELEASE SAVEPOINT") ||
    trimmed.startsWith("ROLLBACK TO SAVEPOINT")
  );
}

function respondAgentLogStreamSql(sql, params) {
  if (sql.includes("certops_agent_log_job_state")) {
    if (sql.includes("FOR UPDATE")) {
      return { rows: [{ next_ingest_order: 0 }] };
    }
    return { rows: [] };
  }
  if (sql.includes("certops_agent_log_stream")) {
    if (sql.includes("UPDATE certops_agent_log_stream")) {
      return { rows: [{ claim_id: params?.[2] ?? null }] };
    }
    return { rows: [] };
  }
  return null;
}

function createMockPool(handler) {
  const state = {
    queries: [],
    released: false,
    transaction: [],
    audits: [],
    jobLogs: [],
    credentialHash: FIXTURE_CREDENTIAL_HASH,
    lockOrder: [],
  };
  const client = {
    query: async (text, params) => {
      const sql = typeof text === "string" ? text : text?.text || "";
      if (sql.includes("certops_managed_cert_quota_")) {
        return { rows: sql.includes("pg_try_advisory_xact_lock") ? [{ locked: true }] : [] };
      }
      if (sql.includes("FROM certops_windows_iis_renewal_consumers c") ||
          (sql.includes("FROM certops_agents a") && sql.includes("latest.presence_state IS DISTINCT FROM 'confirmed_absent'"))) {
        return { rows: [] };
      }
      if (sql.includes("to_regclass('certops_agent_credential_rotations')")) return { rows: [{ rotation_table: null }] };
      if (sql.includes("SELECT credential_hash, status FROM certops_agents")) {
        state.lockOrder.push("agent-lock");
        return { rows: [{ credential_hash: state.credentialHash, status: state.agentStatus || "active" }] };
      }
      if (sql.includes("FROM certificate_jobs") && sql.includes("FOR UPDATE")) state.lockOrder.push("job-lock");
      state.queries.push({ text: sql, params });
      const trimmed = sql.trim().toUpperCase();
      if (
        trimmed === "BEGIN" ||
        trimmed === "COMMIT" ||
        trimmed === "ROLLBACK"
      ) {
        state.transaction.push(trimmed);
        return { rows: [] };
      }
      if (isAgentLogSavepointSql(trimmed)) {
        return { rows: [] };
      }
      const agentLogResponse = respondAgentLogStreamSql(sql, params);
      if (agentLogResponse) {
        return agentLogResponse;
      }
      // Audit inserts are absorbed here rather than in each per-test handler, and
      // the real writeAudit is left in the call path deliberately: that is what
      // proves these events are written on the ingesting transaction's own
      // client, so an agent result cannot commit while its audit row is lost.
      if (sql.includes("INSERT INTO audit_events")) {
        state.audits.push({
          actorUserId: params[0],
          subjectUserId: params[1],
          action: params[2],
          targetType: params[3],
          targetId: params[4],
          metadata: params[6],
          workspaceId: params[7],
        });
        return { rows: [] };
      }
      // Same rationale as audit_events above: absorbed centrally so every
      // existing ingestResult test doesn't need its own branch, while still
      // proving the job-log row is written on the same ingesting
      // transaction's client (Bug 2 regression coverage below reads this).
      if (sql.includes("INSERT INTO certificate_job_log")) {
        state.jobLogs.push({
          workspaceId: params[0],
          jobId: params[1],
          eventType: params[2],
          status: params[3],
          message: params[4],
          metadata: params[5] ? JSON.parse(params[5]) : null,
        });
        return { rows: [] };
      }
      if (
        sql.includes("certops_agent_contact_groups") ||
        (sql.includes("UPDATE certops_agents") &&
          sql.includes("SET contact_group_id"))
      ) {
        return { rows: [] };
      }
      if (sql.includes("SELECT iis_reassociation_requires_absence,fingerprint_sha256,source_ref,key_mode,key_reference FROM managed_certificates")) {
        return { rows: [{ iis_reassociation_requires_absence: state.iisGuardByCertificate?.[params[1]] ?? (state.iisReassociationRequiresAbsence === true), fingerprint_sha256:"a".repeat(64),
          source_ref:state.iisSourceRef || "agent-01/host/iis_binding/Default Web Site:443@192.0.2.10", key_mode:"os-store-managed", key_reference:"winstore://LocalMachine/My/"+"b".repeat(40) }] };
      }
      const response = await handler(sql, params, state);
      if (sql.includes("WHERE credential_prefix = $1") && response.rows[0]) state.credentialHash = response.rows[0].credential_hash;
      return response;
    },
    release: () => {
      state.released = true;
    },
  };
  return {
    state,
    client,
    connect: async () => client,
    query: client.query,
  };
}

function agentFixture(overrides = {}) {
  return bindAuthenticatedAgent({
    id: "agent-row-1",
    workspaceId: WORKSPACE_A,
    agentId: "agent-01",
    name: "Edge agent",
    status: "active",
    protocolVersion: "1.0.0",
    agentVersion: "0.1.0",
    pinnedSigningKeyId: null,
    lastSeenAt: null,
    retiredAt: null,
    ...overrides,
  }, FIXTURE_CREDENTIAL_HASH);
}

function registerEnvelope() {
  return {
    schemaVersion: 1,
    protocolVersion: "1.0.0",
    messageType: "register",
    agentId: "agent-01",
    sentAt: "2026-07-22T10:00:00.000Z",
  };
}

function registerBody(overrides = {}) {
  return {
    bootstrapTokenId: "boot-1",
    agentVersion: "0.1.0",
    registrationId: "550e8400-e29b-41d4-a716-446655440000",
    hostname: "edge-01",
    platform: "linux",
    nodeVersion: "22.1.0",
    declaredTargetSelectors: ["*.example.com"],
    declaredCommandProfileNames: ["nginx-reload"],
    ...overrides,
  };
}

function registrationQueryHandler({
  tokenStatus = "active",
  insertAgent = true,
  replayRow = null,
  replayStatus = "active",
  replayHash = require("node:crypto").createHash("sha256").update(`ttagent_0123456789abcdef_${"c".repeat(64)}`).digest("hex"),
  agentRow = {
    id: "agent-row-1",
    agent_id: "agent-01",
    protocol_version: "1.0.0",
  },
  onReplayInsert = null,
  expireReplayLookup = false,
} = {}) {
  const replays = replayRow ? [replayRow] : [];
  return (sql, params) => {
    if (
      sql.includes("FROM certops_agent_bootstrap_tokens") &&
      sql.includes("FOR UPDATE")
    ) {
      return {
        rows: [{ id: "boot-1", status: tokenStatus, workspace_id: WORKSPACE_A }],
      };
    }
    if (sql.includes("FROM certops_agent_registration_replays")) {
      if (expireReplayLookup) return { rows: [] };
      const match = replays.find(
        (row) =>
          row.bootstrap_token_id === params[0] &&
          row.registration_id === params[1],
      );
      return { rows: match ? [match] : [] };
    }
    if (sql.includes("SELECT credential_hash, status") && sql.includes("workspace_id = $1")) {
      return { rows: [{ credential_hash: replayHash, status: replayStatus }] };
    }
    if (sql.includes("INSERT INTO certops_agents")) {
      if (!insertAgent) return { rows: [] };
      return { rows: [agentRow] };
    }
    if (sql.includes("INSERT INTO certops_agent_registration_replays")) {
      const row = {
        bootstrap_token_id: params[1],
        registration_id: params[2],
        agent_id: params[3],
        credential_ciphertext: params[4],
        encryption_version: params[5],
        protocol_version: params[6],
        signing_key_id: params[7],
        signing_public_key_pem: params[8],
      };
      replays.push(row);
      if (onReplayInsert) onReplayInsert(row, params);
      return { rows: [row] };
    }
    throw new Error(`unexpected query: ${sql}`);
  };
}

describe("agentDispatch.enforceAgentSequence", () => {
  it("accepts a strictly greater sequence via a single CAS UPDATE", async () => {
    const queries = [];
    const client = {
      query: async (sql, params) => {
      if (String(typeof sql === "string" ? sql : sql?.text || "").includes("certops_managed_cert_quota_")) return { rows: [] };
        queries.push({ sql, params });
        return { rows: [{ id: "agent-row-1" }] };
      },
    };
    await enforceAgentSequence({
      client,
      agentRowId: "agent-row-1",
      envelope: { sequence: 7 },
    });
    assert.equal(queries.length, 1);
    assert.match(queries[0].sql, /SET last_sequence = \$2/);
    assert.match(queries[0].sql, /last_sequence < \$2/);
    assert.deepEqual(queries[0].params, ["agent-row-1", 7]);
  });

  it("rejects a replayed/lower sequence with CERTOPS_AGENT_SEQUENCE_REGRESSION", async () => {
    const client = {
      // Zero rows matched: stored last_sequence >= incoming sequence.
      query: async () => ({ rows: [] }),
    };
    await assert.rejects(
      enforceAgentSequence({
        client,
        agentRowId: "agent-row-1",
        envelope: { sequence: 3 },
      }),
      (error) => error.code === CERTOPS_AGENT_SEQUENCE_REGRESSION,
    );
  });

  it("accepts a sequence-less envelope only while the agent has never sequenced", async () => {
    const client = {
      query: async (sql) => {
      if (String(typeof sql === "string" ? sql : sql?.text || "").includes("certops_managed_cert_quota_")) return { rows: [] };
        assert.match(sql, /SELECT last_sequence FROM certops_agents/);
        return { rows: [{ last_sequence: 0 }] };
      },
    };
    await enforceAgentSequence({
      client,
      agentRowId: "agent-row-1",
      envelope: {},
    });
    await enforceAgentSequence({
      client,
      agentRowId: "agent-row-1",
      envelope: { sequence: 0 },
    });
  });

  it("rejects a sequence-less envelope once the agent has sent sequenced traffic (no-bypass)", async () => {
    const client = {
      query: async (sql) => {
      if (String(typeof sql === "string" ? sql : sql?.text || "").includes("certops_managed_cert_quota_")) return { rows: [] };
        assert.match(sql, /SELECT last_sequence FROM certops_agents/);
        return { rows: [{ last_sequence: 12 }] };
      },
    };
    await assert.rejects(
      enforceAgentSequence({
        client,
        agentRowId: "agent-row-1",
        envelope: {},
      }),
      (error) => error.code === CERTOPS_AGENT_SEQUENCE_REGRESSION,
    );
  });
});

describe("agentDispatch.registerAgent", () => {
  let savedRegistrationKey;

  beforeEach(() => {
    savedRegistrationKey = process.env[cryptoTest.ENV_KEY_NAME];
    process.env[cryptoTest.ENV_KEY_NAME] = VALID_REGISTRATION_ENCRYPTION_KEY;
  });

  afterEach(() => {
    if (savedRegistrationKey === undefined) {
      delete process.env[cryptoTest.ENV_KEY_NAME];
    } else {
      process.env[cryptoTest.ENV_KEY_NAME] = savedRegistrationKey;
    }
  });

  it("registers happy path: inserts row, consumes token, persists encrypted replay, returns credential once", async () => {
    const persisted = [];
    const dbPool = createMockPool(
      registrationQueryHandler({
        onReplayInsert: (row) => persisted.push(row),
      }),
    );
    const consumed = [];
    const credential = `ttagent_0123456789abcdef_${"b".repeat(64)}`;
    const result = await registerAgent({
      dbPool,
      bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A },
      envelope: registerEnvelope(),
      body: registerBody(),
      deps: {
        ensureActiveSigningKey: async () => ({
          signingKeyId: "key-1",
          publicKeyPem: "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----",
        }),
        generateAgentCredential: () => ({
          credentialPrefix: "ttagent_0123456789abcdef",
          credentialHash: "hash",
          plaintextCredential: credential,
        }),
        consumeBootstrapToken: async (options) => {
          consumed.push(options);
          return { id: "boot-1" };
        },
      },
    });

    assert.equal(result.agentId, "agent-01");
    assert.equal(result.protocolVersion, "1.0.0");
    assert.equal(result.signingKeyId, "key-1");
    assert.equal(result.credential, credential);
    assert.match(result.signingPublicKeyPem, /BEGIN PUBLIC KEY/);
    assert.equal(consumed.length, 1);
    assert.equal(consumed[0].tokenId, "boot-1");
    assert.equal(consumed[0].agentRowId, "agent-row-1");
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0].registration_id, registerBody().registrationId);
    assert.notEqual(persisted[0].credential_ciphertext, credential);
    assert.equal(persisted[0].credential_ciphertext.includes("ttagent_"), false);
    assert.match(
      persisted[0].credential_ciphertext,
      /^[a-f0-9]+:[a-f0-9]+:[a-f0-9]+$/,
    );
    assert.equal(persisted[0].encryption_version, ENCRYPTION_VERSION);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
    assert.equal(dbPool.state.released, true);
  });

  it("copies bootstrap contactGroupIds onto the agent join table", async () => {
    const dbPool = createMockPool(registrationQueryHandler());
    await registerAgent({
      dbPool,
      bootstrapToken: {
        id: "boot-1",
        workspaceId: WORKSPACE_A,
        contactGroupId: "alerts",
        contactGroupIds: ["ops", "alerts"],
      },
      envelope: registerEnvelope(),
      body: registerBody(),
      deps: {
        ensureActiveSigningKey: async () => ({
          signingKeyId: "key-1",
          publicKeyPem: "pem",
        }),
        generateAgentCredential: () => ({
          credentialPrefix: "ttagent_0123456789abcdef",
          credentialHash: "hash",
          plaintextCredential: `ttagent_0123456789abcdef_${"a".repeat(64)}`,
        }),
        consumeBootstrapToken: async () => ({ id: "boot-1" }),
      },
    });
    const insert = dbPool.state.queries.find((query) =>
      query.text.includes("INSERT INTO certops_agent_contact_groups"),
    );
    assert.ok(insert, "expected join-table insert");
    assert.deepEqual(insert.params, [
      "agent-row-1",
      WORKSPACE_A,
      ["alerts", "ops"],
    ]);
  });

  it("fails closed when the registration encryption key is missing", async () => {
    delete process.env[cryptoTest.ENV_KEY_NAME];
    const dbPool = createMockPool(registrationQueryHandler());
    await assert.rejects(
      registerAgent({
        dbPool,
        bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A },
        envelope: registerEnvelope(),
        body: registerBody(),
        deps: {
          ensureActiveSigningKey: async () => ({
            signingKeyId: "key-1",
            publicKeyPem: "pem",
          }),
          generateAgentCredential: () => ({
            credentialPrefix: "ttagent_0123456789abcdef",
            credentialHash: "hash",
            plaintextCredential: `ttagent_0123456789abcdef_${"e".repeat(64)}`,
          }),
          consumeBootstrapToken: async () => ({ id: "boot-1" }),
        },
      }),
      (error) =>
        error.code === "CERTOPS_REGISTRATION_ENCRYPTION_KEY_MISSING" &&
        !String(error.message).includes("ttagent_"),
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("replays the same response for a retry with the same registrationId after the token is spent", async () => {
    const credential = `ttagent_0123456789abcdef_${"c".repeat(64)}`;
    const ciphertext = encryptRegistrationCredential(credential);
    const dbPool = createMockPool(
      registrationQueryHandler({
        tokenStatus: "used",
        replayRow: {
          bootstrap_token_id: "boot-1",
          registration_id: "550e8400-e29b-41d4-a716-446655440000",
          agent_id: "agent-01",
          credential_ciphertext: ciphertext,
          encryption_version: ENCRYPTION_VERSION,
          protocol_version: "1.0.0",
          signing_key_id: "key-1",
          signing_public_key_pem: "pem-1",
        },
      }),
    );
    let consumeCalls = 0;
    const result = await registerAgent({
      dbPool,
      bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A, status: "used" },
      envelope: registerEnvelope(),
      body: registerBody(),
      deps: {
        ensureActiveSigningKey: async () => {
          throw new Error("must not mint on replay");
        },
        generateAgentCredential: () => {
          throw new Error("must not mint on replay");
        },
        consumeBootstrapToken: async () => {
          consumeCalls += 1;
          return null;
        },
      },
    });

    assert.deepEqual(result, {
      agentId: "agent-01",
      credential,
      protocolVersion: "1.0.0",
      signingKeyId: "key-1",
      signingPublicKeyPem: "pem-1",
    });
    assert.equal(consumeCalls, 0);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  for (const [name, replayStatus, replayHash] of [
    ["retired", "retired", require("node:crypto").createHash("sha256").update(`ttagent_0123456789abcdef_${"c".repeat(64)}`).digest("hex")],
    ["replaced credential", "active", "f".repeat(64)],
  ]) {
    it(`rejects registration replay after ${name}`, async () => {
      const credential = `ttagent_0123456789abcdef_${"c".repeat(64)}`;
      const dbPool = createMockPool(registrationQueryHandler({ tokenStatus: "used", replayStatus, replayHash,
        replayRow: { bootstrap_token_id: "boot-1", registration_id: "550e8400-e29b-41d4-a716-446655440000",
          agent_id: "agent-01", credential_ciphertext: encryptRegistrationCredential(credential),
          encryption_version: ENCRYPTION_VERSION, protocol_version: "1.0.0" } }));
      await assert.rejects(registerAgent({ dbPool, bootstrapToken: { id: "boot-1" },
        envelope: registerEnvelope(), body: registerBody() }), { code: CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED });
      assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
    });
  }

  it("hard-rejects a different registrationId against an already-spent token", async () => {
    const dbPool = createMockPool(
      registrationQueryHandler({ tokenStatus: "used" }),
    );
    await assert.rejects(
      registerAgent({
        dbPool,
        bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A, status: "used" },
        envelope: registerEnvelope(),
        body: registerBody({ registrationId: "different-registration-id" }),
        deps: {
          ensureActiveSigningKey: async () => ({
            signingKeyId: "key-1",
            publicKeyPem: "pem",
          }),
          generateAgentCredential: () => ({
            credentialPrefix: "ttagent_0123456789abcdef",
            credentialHash: "hash",
            plaintextCredential: `ttagent_0123456789abcdef_${"a".repeat(64)}`,
          }),
          consumeBootstrapToken: async () => null,
        },
      }),
      (error) => error.code === CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("rejects replay after the encrypted row expires", async () => {
    const credential = `ttagent_0123456789abcdef_${"f".repeat(64)}`;
    const dbPool = createMockPool(
      registrationQueryHandler({
        tokenStatus: "used",
        expireReplayLookup: true,
        replayRow: {
          bootstrap_token_id: "boot-1",
          registration_id: "550e8400-e29b-41d4-a716-446655440000",
          agent_id: "agent-01",
          credential_ciphertext: encryptRegistrationCredential(credential),
          encryption_version: ENCRYPTION_VERSION,
          protocol_version: "1.0.0",
          signing_key_id: "key-1",
          signing_public_key_pem: "pem-1",
        },
      }),
    );
    await assert.rejects(
      registerAgent({
        dbPool,
        bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A, status: "used" },
        envelope: registerEnvelope(),
        body: registerBody(),
        deps: {
          ensureActiveSigningKey: async () => ({
            signingKeyId: "key-1",
            publicKeyPem: "pem",
          }),
          generateAgentCredential: () => ({
            credentialPrefix: "ttagent_0123456789abcdef",
            credentialHash: "hash",
            plaintextCredential: credential,
          }),
          consumeBootstrapToken: async () => null,
        },
      }),
      (error) => error.code === CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
    );
  });

  it("treats a corrupt ciphertext as replay-not-available (spent token hard-rejects)", async () => {
    const dbPool = createMockPool(
      registrationQueryHandler({
        tokenStatus: "used",
        replayRow: {
          bootstrap_token_id: "boot-1",
          registration_id: "550e8400-e29b-41d4-a716-446655440000",
          agent_id: "agent-01",
          credential_ciphertext: "deadbeef:00:ff",
          encryption_version: ENCRYPTION_VERSION,
          protocol_version: "1.0.0",
          signing_key_id: "key-1",
          signing_public_key_pem: "pem-1",
        },
      }),
    );
    await assert.rejects(
      registerAgent({
        dbPool,
        bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A, status: "used" },
        envelope: registerEnvelope(),
        body: registerBody(),
        deps: {
          ensureActiveSigningKey: async () => {
            throw new Error("must not mint");
          },
          generateAgentCredential: () => {
            throw new Error("must not mint");
          },
          consumeBootstrapToken: async () => null,
        },
      }),
      (error) =>
        error.code === CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED &&
        !String(error.message).includes("ttagent_"),
    );
  });

  it("answers the consumed-race with the generic 401 code and rolls back", async () => {
    const dbPool = createMockPool(registrationQueryHandler());
    await assert.rejects(
      registerAgent({
        dbPool,
        bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A },
        envelope: registerEnvelope(),
        body: registerBody(),
        deps: {
          ensureActiveSigningKey: async () => ({
            signingKeyId: "key-1",
            publicKeyPem: "pem",
          }),
          generateAgentCredential: () => ({
            credentialPrefix: "ttagent_0123456789abcdef",
            credentialHash: "hash",
            plaintextCredential: `ttagent_0123456789abcdef_${"a".repeat(64)}`,
          }),
          // Lost the single-use race.
          consumeBootstrapToken: async () => null,
        },
      }),
      (error) => error.code === CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
    assert.equal(dbPool.state.released, true);
  });

  it("seeds last_sequence from the register envelope (new generation), 0 when absent", async () => {
    const insertParams = [];
    const makePool = () => {
      const pool = createMockPool(registrationQueryHandler());
      const original = pool.client.query.bind(pool.client);
      pool.client.query = async (text, params) => {
        const sql = typeof text === "string" ? text : text?.text || "";
        if (sql.includes("INSERT INTO certops_agents")) {
          insertParams.push(params);
        }
        return original(text, params);
      };
      return pool;
    };
    const deps = {
      ensureActiveSigningKey: async () => ({ signingKeyId: "key-1", publicKeyPem: "pem" }),
      generateAgentCredential: () => ({
        credentialPrefix: "ttagent_0123456789abcdef",
        credentialHash: "hash",
        plaintextCredential: `ttagent_0123456789abcdef_${"a".repeat(64)}`,
      }),
      consumeBootstrapToken: async () => ({ id: "boot-1" }),
    };

    await registerAgent({
      dbPool: makePool(),
      bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A },
      envelope: { ...registerEnvelope(), sequence: 5 },
      body: registerBody(),
      deps,
    });
    await registerAgent({
      dbPool: makePool(),
      bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A },
      envelope: registerEnvelope(),
      body: registerBody({ registrationId: "second-registration-id" }),
      deps,
    });

    // last_sequence is the 14th insert parameter.
    assert.equal(insertParams[0][13], 5);
    assert.equal(insertParams[1][13], 0);
  });

  it("resolves sequential duplicate registrationIds to a single agent credential", async () => {
    const credential = `ttagent_0123456789abcdef_${"d".repeat(64)}`;
    const sharedReplays = [];
    let tokenStatus = "active";
    let agentInserted = false;
    const handler = (sql, params) => {
      if (
        sql.includes("FROM certops_agent_bootstrap_tokens") &&
        sql.includes("FOR UPDATE")
      ) {
        return {
          rows: [
            { id: "boot-1", status: tokenStatus, workspace_id: WORKSPACE_A },
          ],
        };
      }
      if (sql.includes("FROM certops_agent_registration_replays")) {
        const match = sharedReplays.find(
          (row) =>
            row.bootstrap_token_id === params[0] &&
            row.registration_id === params[1],
        );
        return { rows: match ? [match] : [] };
      }
      if (sql.includes("SELECT credential_hash, status") && sql.includes("workspace_id = $1")) {
        return { rows: [{ credential_hash: require("node:crypto").createHash("sha256").update(credential).digest("hex"), status: "active" }] };
      }
      if (sql.includes("INSERT INTO certops_agents")) {
        if (agentInserted) return { rows: [] };
        agentInserted = true;
        return {
          rows: [
            {
              id: "agent-row-1",
              agent_id: "agent-01",
              protocol_version: "1.0.0",
            },
          ],
        };
      }
      if (sql.includes("INSERT INTO certops_agent_registration_replays")) {
        const row = {
          bootstrap_token_id: params[1],
          registration_id: params[2],
          agent_id: params[3],
          credential_ciphertext: params[4],
          encryption_version: params[5],
          protocol_version: params[6],
          signing_key_id: params[7],
          signing_public_key_pem: params[8],
        };
        sharedReplays.push(row);
        tokenStatus = "used";
        return { rows: [row] };
      }
      throw new Error(`unexpected query: ${sql}`);
    };

    const deps = {
      ensureActiveSigningKey: async () => ({
        signingKeyId: "key-1",
        publicKeyPem: "pem-1",
      }),
      generateAgentCredential: () => ({
        credentialPrefix: "ttagent_0123456789abcdef",
        credentialHash: "hash",
        plaintextCredential: credential,
      }),
      consumeBootstrapToken: async () => {
        tokenStatus = "used";
        return { id: "boot-1" };
      },
    };

    const first = await registerAgent({
      dbPool: createMockPool(handler),
      bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A },
      envelope: registerEnvelope(),
      body: registerBody(),
      deps,
    });
    const second = await registerAgent({
      dbPool: createMockPool(handler),
      bootstrapToken: { id: "boot-1", workspaceId: WORKSPACE_A, status: "used" },
      envelope: registerEnvelope(),
      body: registerBody(),
      deps,
    });

    assert.deepEqual(first, second);
    assert.equal(sharedReplays.length, 1);
    assert.equal(agentInserted, true);
    assert.equal(sharedReplays[0].credential_ciphertext.includes("ttagent_"), false);
  });

  it("uses a configurable short replay TTL defaulting to 15 minutes", () => {
    assert.equal(dispatchTest.DEFAULT_REGISTRATION_REPLAY_TTL_MS, 15 * 60 * 1000);
    assert.equal(dispatchTest.registrationReplayTtlMs({}), 15 * 60 * 1000);
    assert.equal(
      dispatchTest.registrationReplayTtlMs({
        CERTOPS_REGISTRATION_REPLAY_TTL_MS: "60000",
      }),
      60000,
    );
    assert.equal(
      dispatchTest.registrationReplayTtlMs({
        CERTOPS_REGISTRATION_REPLAY_TTL_MS: "nope",
      }),
      15 * 60 * 1000,
    );
  });
});

describe("agentDispatch.recordHeartbeat", () => {
  it("recovers an offline agent to active and reports the signing key", async () => {
    const updates = [];
    const dbPool = createMockPool((sql, params) => {
      updates.push({ sql, params });
      return {
        rows: [
          {
            id: "agent-row-1",
            status: "active",
            last_seen_at: new Date("2026-07-22T10:00:00.000Z"),
          },
        ],
      };
    });

    const result = await recordHeartbeat({
      dbPool,
      agent: agentFixture({ status: "offline" }),
      envelope: { clockOffsetMs: 12 },
      body: { agentVersion: "0.1.1", ntpSynced: true, uptimeSeconds: 3600 },
      deps: {
        getActiveSigningKeyPublicInfo: async () => ({
          signingKeyId: "key-1",
          publicKeyPem: "pem",
        }),
        getSigningKeyRotationNotice: async () => null,
        acknowledgeSigningKey: async () => ({ acknowledged: false }),
      },
    });

    assert.equal(result.ok, true);
    assert.equal(result.status, "active");
    assert.equal(result.signingKeyId, "key-1");
    assert.equal(result.signingPublicKeyPem, "pem");
    assert.equal(result.signingKeyRotation, null);
    const heartbeatWrites = updates.filter(({ sql }) =>
      sql.includes("last_seen_at = NOW()"),
    );
    assert.equal(heartbeatWrites.length, 1);
    const sql = heartbeatWrites[0].sql;
    assert.match(sql, /status = CASE WHEN status = 'offline' THEN 'active'/);
    assert.match(sql, /status <> 'retired'/);
    assert.match(sql, /last_seen_at = NOW\(\)/);
    // The sequence bump and heartbeat write share one transaction.
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("re-declares capabilities on heartbeat, so an in-place upgrade advertises new ones without re-enrollment", async () => {
    const updates = [];
    const dbPool = createMockPool((sql, params) => {
      updates.push({ sql, params });
      return {
        rows: [
          {
            id: "agent-row-1",
            status: "active",
            last_seen_at: new Date("2026-07-22T10:00:00.000Z"),
          },
        ],
      };
    });

    await recordHeartbeat({
      dbPool,
      agent: agentFixture(),
      envelope: { clockOffsetMs: null },
      body: {
        agentVersion: "0.2.0",
        declaredCapabilities: ["evidence-claim-binding-v1", "windows-cert-store-v1"],
      },
      deps: {
        getActiveSigningKeyPublicInfo: async () => null,
        getSigningKeyRotationNotice: async () => null,
        acknowledgeSigningKey: async () => ({ acknowledged: false }),
      },
    });

    const heartbeatWrites = updates.filter(({ sql }) =>
      sql.includes("last_seen_at = NOW()"),
    );
    assert.equal(heartbeatWrites.length, 1);
    assert.match(heartbeatWrites[0].sql, /declared_capabilities = CASE/);
    const declaredCapabilitiesParam = heartbeatWrites[0].params[11];
    assert.deepEqual(
      JSON.parse(declaredCapabilitiesParam),
      ["evidence-claim-binding-v1", "windows-cert-store-v1"],
    );
  });

  // Capability declaration is three-valued. These three tests pin each arm,
  // because collapsing "omitted" into "empty" would make capability removal
  // impossible and leave a downgraded agent eligible for jobs it can no
  // longer execute.
  const heartbeatCapabilityParam = async (body) => {
    const updates = [];
    const dbPool = createMockPool((sql, params) => {
      updates.push({ sql, params });
      return {
        rows: [
          {
            id: "agent-row-1",
            status: "active",
            last_seen_at: new Date("2026-07-22T10:00:00.000Z"),
          },
        ],
      };
    });

    await recordHeartbeat({
      dbPool,
      agent: agentFixture(),
      envelope: { clockOffsetMs: null },
      body,
      deps: {
        getActiveSigningKeyPublicInfo: async () => null,
        getSigningKeyRotationNotice: async () => null,
        acknowledgeSigningKey: async () => ({ acknowledged: false }),
      },
    });

    const heartbeatWrites = updates.filter(({ sql }) =>
      sql.includes("last_seen_at = NOW()"),
    );
    assert.equal(heartbeatWrites.length, 1);
    return {
      sql: heartbeatWrites[0].sql,
      param: heartbeatWrites[0].params[11],
      audits: dbPool.state.audits,
    };
  };

  // ADR-0012 decision 17: this test used to pin ONLY the value-preserving
  // arm and left the freshness epoch (capabilities_updated_at) and the
  // absence of an audit event unchecked. Rewritten, not deleted: the
  // ungated preserve-arm behavior it originally covered is still correct
  // and unchanged by decision 17, so it stays asserted below; the new
  // assertions cover what decision 17 adds on the very same absent-arm
  // path (the epoch must be preserved too, and nothing should be audited
  // for a message that wrote nothing).
  it("preserves the stored capability set and its freshness epoch when a heartbeat omits declaredCapabilities, and audits nothing", async () => {
    const { sql, param, audits } = await heartbeatCapabilityParam({
      agentVersion: "0.2.0",
    });

    // NULL is the wire representation of "omitted": the SQL's
    // CASE ... WHEN $12::jsonb IS NULL THEN declared_capabilities arm is what
    // preserves the stored value, so the app layer must send null here rather
    // than an empty array (which now means "clear").
    assert.equal(param, null);
    assert.match(sql, /WHEN \$12::jsonb IS NULL THEN declared_capabilities/);

    // The freshness epoch the claim-time gate reads must be preserved on
    // exactly the same condition as the value: an omitted declaration
    // asserts nothing, so it must not manufacture a fresh timestamp for a
    // capability set that did not just get re-declared.
    assert.match(
      sql,
      /WHEN \$12::jsonb IS NULL THEN capabilities_updated_at/,
    );

    // No write to declared_capabilities happened, so there is nothing to
    // audit; the absent-preserves path must stay silent.
    assert.deepEqual(audits, []);
  });

  it("clears the stored capability set when a heartbeat sends an explicit empty array, stamping a fresh epoch and an audit event", async () => {
    // heartbeatCapabilityParam's shared mock never returns a real previous
    // value for the pre-write read (see the dedicated mock below and in the
    // "audits the previous and new capability sets together" test), which
    // would make this look like []->[] - a no-op under the corrected
    // change-detection - rather than the real scenario this test means to
    // cover: an agent that WAS declaring something now explicitly clears it.
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT declared_capabilities FROM certops_agents")) {
        return { rows: [{ declared_capabilities: ["evidence-claim-binding-v1"] }] };
      }
      return {
        rows: [
          {
            id: "agent-row-1",
            status: "active",
            last_seen_at: new Date("2026-07-22T10:00:00.000Z"),
          },
        ],
      };
    });

    await recordHeartbeat({
      dbPool,
      agent: agentFixture(),
      envelope: { clockOffsetMs: null },
      body: { agentVersion: "0.2.0", declaredCapabilities: [] },
      deps: {
        getActiveSigningKeyPublicInfo: async () => null,
        getSigningKeyRotationNotice: async () => null,
        acknowledgeSigningKey: async () => ({ acknowledged: false }),
      },
    });

    const heartbeatWrites = dbPool.state.queries.filter(({ text }) =>
      text.includes("last_seen_at = NOW()"),
    );
    assert.equal(heartbeatWrites.length, 1);
    const param = heartbeatWrites[0].params[11];

    // Present-but-empty is a deliberate declaration of "I support nothing",
    // not a no-op, so it must reach the UPDATE as [] and overwrite the
    // stored set.
    assert.equal(typeof param, "string");
    assert.deepEqual(JSON.parse(param), []);

    // An explicit [] is still a real assertion ("I support nothing, as of
    // now"), so the freshness epoch advances, and since the stored set was
    // non-empty this is a genuine change, audited exactly like a non-empty
    // replace.
    assert.match(heartbeatWrites[0].text, /capabilities_updated_at = CASE/);
    assert.equal(dbPool.state.audits.length, 1);
    assert.equal(
      dbPool.state.audits[0].action,
      "CERTOPS_AGENT_CAPABILITIES_CHANGED",
    );
    assert.deepEqual(dbPool.state.audits[0].metadata.declaredCapabilities, []);
    assert.deepEqual(dbPool.state.audits[0].metadata.previousCapabilities, [
      "evidence-claim-binding-v1",
    ]);
  });

  it("does NOT audit a heartbeat that re-sends the exact same capability set it already stored", async () => {
    // This is the production shape, not an edge case: the agent re-declares
    // its constant declaredCapabilities on every heartbeat by design (see
    // packages/agent/src/index.js), so almost every heartbeat from a real
    // fleet looks exactly like this - same set, sent again. Auditing this
    // as "changed" would write one CERTOPS_AGENT_CAPABILITIES_CHANGED row
    // per agent per heartbeat interval, forever.
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT declared_capabilities FROM certops_agents")) {
        return {
          rows: [
            {
              declared_capabilities: [
                "evidence-claim-binding-v1",
                "windows-cert-store-v1",
              ],
            },
          ],
        };
      }
      return {
        rows: [
          {
            id: "agent-row-1",
            status: "active",
            last_seen_at: new Date("2026-07-22T10:00:00.000Z"),
          },
        ],
      };
    });

    await recordHeartbeat({
      dbPool,
      agent: agentFixture(),
      envelope: { clockOffsetMs: null },
      body: {
        agentVersion: "0.2.0",
        // Same two capabilities, reversed order - still the same set.
        declaredCapabilities: ["windows-cert-store-v1", "evidence-claim-binding-v1"],
      },
      deps: {
        getActiveSigningKeyPublicInfo: async () => null,
        getSigningKeyRotationNotice: async () => null,
        acknowledgeSigningKey: async () => ({ acknowledged: false }),
      },
    });

    const heartbeatWrites = dbPool.state.queries.filter(({ text }) =>
      text.includes("last_seen_at = NOW()"),
    );
    assert.equal(heartbeatWrites.length, 1);

    // The value write and the freshness-epoch stamp still happen - this is
    // still a real assertion of "this is my current set as of right now" -
    // only the audit event is suppressed.
    assert.match(
      heartbeatWrites[0].text,
      /WHEN \$12::jsonb IS NULL THEN capabilities_updated_at/,
    );
    assert.deepEqual(dbPool.state.audits, []);
  });

  it("replaces the stored capability set on a downgrade that drops one capability", async () => {
    // An agent that previously declared two capabilities and is rolled back
    // to a build supporting only one is stored with exactly the one it
    // still supports. This test only proves the SQL/parameter shape reaches
    // the UPDATE correctly against a MOCKED pool; it does not and cannot
    // exercise the actual claim-time consequence (that the dropped
    // capability stops matching gated job selection), since no real
    // predicate is evaluated here. That end-to-end behavior, against a real
    // database, is covered by
    // tests/integration/certops-issuance-claim-gating.test.js.
    const { param, sql, audits } = await heartbeatCapabilityParam({
      agentVersion: "0.1.0",
      declaredCapabilities: ["evidence-claim-binding-v1"],
    });

    assert.deepEqual(JSON.parse(param), ["evidence-claim-binding-v1"]);
    // A real write happened: the freshness epoch must advance and the
    // capability change must be audited (ADR-0012 decision 17).
    assert.match(
      sql,
      /WHEN \$12::jsonb IS NULL THEN capabilities_updated_at/,
    );
    assert.equal(audits.length, 1);
    assert.equal(audits[0].action, "CERTOPS_AGENT_CAPABILITIES_CHANGED");
    assert.deepEqual(audits[0].metadata.declaredCapabilities, [
      "evidence-claim-binding-v1",
    ]);
  });

  it("audits the previous and new capability sets together when a heartbeat changes declaredCapabilities", async () => {
    // heartbeatCapabilityParam's shared mock never returns a real previous
    // value for the pre-write read, so the previousCapabilities half of the
    // audit payload needs its own fixture that distinguishes the read from
    // the write.
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT declared_capabilities FROM certops_agents")) {
        return {
          rows: [
            {
              declared_capabilities: [
                "evidence-claim-binding-v1",
                "windows-cert-store-v1",
              ],
            },
          ],
        };
      }
      return {
        rows: [
          {
            id: "agent-row-1",
            status: "active",
            last_seen_at: new Date("2026-07-22T10:00:00.000Z"),
          },
        ],
      };
    });

    await recordHeartbeat({
      dbPool,
      agent: agentFixture(),
      envelope: { clockOffsetMs: null },
      body: {
        agentVersion: "0.1.0",
        declaredCapabilities: ["evidence-claim-binding-v1"],
      },
      deps: {
        getActiveSigningKeyPublicInfo: async () => null,
        getSigningKeyRotationNotice: async () => null,
        acknowledgeSigningKey: async () => ({ acknowledged: false }),
      },
    });

    assert.equal(dbPool.state.audits.length, 1);
    const [event] = dbPool.state.audits;
    assert.equal(event.action, "CERTOPS_AGENT_CAPABILITIES_CHANGED");
    assert.deepEqual(event.metadata.previousCapabilities, [
      "evidence-claim-binding-v1",
      "windows-cert-store-v1",
    ]);
    assert.deepEqual(event.metadata.declaredCapabilities, [
      "evidence-claim-binding-v1",
    ]);
  });

  it("drops non-string and empty capability entries before replacing the set", async () => {
    const { param } = await heartbeatCapabilityParam({
      agentVersion: "0.2.0",
      declaredCapabilities: ["windows-cert-store-v1", "", null, 7, "iis-binding-v1"],
    });

    assert.deepEqual(JSON.parse(param), [
      "windows-cert-store-v1",
      "iis-binding-v1",
    ]);
  });

  it("rejects a sequence regression before any heartbeat write", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SET last_sequence")) {
        // CAS matches zero rows: regression.
        return { rows: [] };
      }
      throw new Error(`no heartbeat write expected, got: ${sql}`);
    });

    await assert.rejects(
      recordHeartbeat({
        dbPool,
        agent: agentFixture(),
        envelope: { clockOffsetMs: null, sequence: 2 },
        body: { agentVersion: "0.1.0" },
        deps: {
          getActiveSigningKeyPublicInfo: async () => null,
        },
      }),
      (error) => error.code === CERTOPS_AGENT_SEQUENCE_REGRESSION,
    );
  });
});

describe("agentDispatch.claimJobs", () => {
  it("fails closed when rotation is enabled but its schema is absent", async () => {
    const dbPool = createMockPool(() => { throw new Error("claim must not proceed"); });
    await assert.rejects(claimJobs({ dbPool, agent: agentFixture(), env: { CERTOPS_AGENT_ROTATION_ALL_API_FENCED: "true" },
      deps: { enforceAgentSequence: async () => {} } }), { code: "CERTOPS_AGENT_ROTATION_SCHEMA_UNAVAILABLE" });
  });
  for (const platform of ["win32", "linux"]) {
    for (const missing of [null, "windows-material-iis-v1", "windows-cert-store-v1", "iis-binding-v1"]) {
      it(`authenticated ${platform} claim enforces persisted Windows capabilities: ${missing || "qualified"}`, async () => {
        const credentials = require("../../apps/api/services/certops/agentCredentials").generateAgentCredential();
        const windows = ["windows-material-iis-v1", "windows-cert-store-v1", "iis-binding-v1"];
        const capabilities = ["material-store-vault-kv2-v1", "deploy-from-store-v1", "evidence-claim-binding-v1",
          ...windows.filter(value => value !== missing)];
        const row = { id: 42, workspace_id: WORKSPACE_A, operation: "deploy-from-store",
          subject_type: "managed_certificate", subject_id: "cert-1", payload: {},
          assigned_agent_id: "agent-row-1", executor_kind: "agent" };
        const dbPool = createMockPool((sql, params) => {
          if (sql.includes("WHERE credential_prefix = $1")) {
            assert.equal(params[0], credentials.credentialPrefix);
            return { rows: [{ id: "agent-row-1", workspace_id: WORKSPACE_A, agent_id: "agent-01",
              credential_hash: credentials.credentialHash, status: "active", protocol_version: "1.0.0", agent_version: "0.18.2" }] };
          }
          if (sql.includes("SELECT last_sequence")) return { rows: [{ last_sequence: 0 }] };
          if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
          if (sql.includes("SELECT declared_target_selectors")) {
            // Model a real SELECT projection: an unselected column is absent.
            return { rows: [{ declared_capabilities: capabilities, capabilities_updated_at: new Date().toISOString(),
              ...( /\bplatform\b/.test(sql) ? { platform } : {}) }] };
          }
          if (sql.includes("FOR UPDATE SKIP LOCKED")) return { rows: [row] };
          if (sql.includes("SET status = 'claimed'")) return { rows: [{ ...row, claim_id: "claim-1", attempt_count: 1,
            lease_expires_at: new Date(Date.now() + 900000) }] };
          throw new Error(`unexpected query: ${sql}`);
        });
        const req = { headers: { authorization: `Bearer ${credentials.plaintextCredential}` } };
        let authenticated = false;
        await require("../../apps/api/middleware/agent-auth").createAgentCredentialAuth({ client: dbPool })(req,
          { status() { throw new Error("authentication failed"); } }, error => {
            if (error) throw error;
            authenticated = true;
          });
        assert.equal(authenticated, true);
        assert.equal(req.certopsAgent.platform, undefined, "credential metadata deliberately omits platform");
        const result = await claimJobs({ dbPool, agent: req.certopsAgent,
          body: { supportedActions: ["deploy-from-store"], platform: platform === "win32" ? "linux" : "win32" },
          env: { CERTOPS_AGENT_LOG_STORAGE_ENABLED: "false" }, deps: CLAIM_DEPS_BASE });
        const expected = platform !== "win32" || missing === null ? 1 : 0;
        assert.equal(result.jobs.length, expected);
        assert.equal(dbPool.state.queries.filter(query => query.text.includes("SET status = 'claimed'")).length, expected,
          "rejected claims do not create a lease, increment attempts or sign a job");
      });
    }
  }

  const CLAIM_DEPS_BASE = {
    lockWorkspaceForCertOpsSideEffect: async () => ({ locked: true }),
    signJobForDispatch: async ({ job }) => ({
      ...job,
      nonce: "n-1",
      issuedAt: "2026-07-22T10:00:00.000Z",
      expiresAt: "2026-07-22T10:05:00.000Z",
      signingKeyId: "key-1",
      signature: "sig",
    }),
  };


  it("reserves destination ownership in the same transaction as the signed claim", async () => {
    const {
      computeCanonicalIntentHash, computeJobPayloadApprovalHash,
    } = require("../../apps/api/services/certops/jobApprovals");
    const {
      hasMatchingDeploymentDestinationOperation, hashDeploymentDestinationValidation,
    } = require("../../packages/contracts/certops/deployment-destination.cjs");
    const agent = agentFixture({ agentId: "wire-agent-id" });
    const validationJobId = "00000000-0000-4000-8000-000000000030";
    const validationClaimId = "00000000-0000-4000-8000-000000000031";
    const deploymentDestination = {
      version: 1, zoneRef: "zone-1", destinationKind: "test-appliance", destinationRef: "portal-1",
      materialRef: "certificate-local", materialRevision: "revision-2", fingerprintSha256: "a".repeat(64),
    };
    const validation = {
      configurationSha256: "a".repeat(64), trustSha256: "b".repeat(64), observedStateSha256: "c".repeat(64),
      planSha256: "d".repeat(64), affectedServiceRefs: ["portal"], permittedEffects: ["replace-cert"],
      mutationDomainSha256: "f".repeat(64),
    };
    const receipt = {
      version: 1, validation, bindingSha256: hashDeploymentDestinationValidation({
        workspaceId: agent.workspaceId, agentId: agent.agentId, jobId: validationJobId,
        claimId: validationClaimId, deploymentDestination,
      }, validation),
    };
    const payload = {
      schemaVersion: 1, deploymentDestination,
      deploymentDestinationExecution: { version: 1, validationJobId, validationClaimId, receipt },
    };
    const operation = "execute-deployment-destination";
    const row = {
      id: "00000000-0000-4000-8000-000000000032", workspace_id: agent.workspaceId, operation, executor_kind: "agent",
      status: "pending", mode: "real", source: "api", attempt_count: 0, payload, assigned_agent_id: agent.id,
      required_target_selector: deploymentDestination.destinationRef, requested_by_user_id: "requester",
      approved_by_user_id: "approver", approved_at: new Date(),
      approved_payload_hash: computeJobPayloadApprovalHash(payload),
      approved_canonical_intent_hash: computeCanonicalIntentHash({
        operation, assignedAgentId: agent.id, requiredTargetSelector: deploymentDestination.destinationRef, payload,
      }),
    };
    const domain = "f".repeat(64);

    for (const scenario of ["no-verifier", "conflict", "signing-failure", "success"]) {
      let reserved;
      let claimed = false;
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("SELECT last_sequence")) return { rows: [{ last_sequence: 0 }] };
        if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
        if (sql.includes("SELECT declared_target_selectors")) {
          return { rows: [{ declared_target_selectors: [deploymentDestination.destinationRef] }] };
        }
        if (sql.includes("FOR UPDATE SKIP LOCKED")) return { rows: [row] };
        if (sql.includes("validation_fresh")) {
          return { rows: [{
            id: validationJobId, claim_id: validationClaimId, validation_fresh: true, payload: { deploymentDestination },
            result_metadata: { deploymentDestinationValidation: { version: 1, agentId: agent.agentId, claimId: validationClaimId, receipt } },
          }] };
        }
        if (sql.includes("pg_try_advisory_xact_lock")) return { rows: [{ locked: true }] };
        if (sql.includes("INSERT INTO certops_deployment_destination_operations")) {
          if (scenario === "conflict") return { rows: [] };
          reserved = params;
          return { rows: [{ operation_id: params[2] }] };
        }
        if (sql.includes("SET status = 'claimed'")) {
          claimed = true;
          assert.equal(params[3], reserved[4]);
          assert.match(sql, /claim_id = \$4::uuid/);
          return { rows: [{ ...row, status: "claimed", claim_id: params[3], attempt_count: 1,
            lease_expires_at: new Date(Date.now() + 60_000), created_at: new Date(),
          }] };
        }
        throw new Error(`unexpected query: ${sql}`);
      });
      const poll = () => claimJobs({
        dbPool, agent, body: { supportedActions: [operation] }, env: { CERTOPS_AGENT_LOG_STORAGE_ENABLED: "false" },
        deps: {
          ...CLAIM_DEPS_BASE,
          deploymentDestinationPolicy: {
            authorize: () => true, resolveMutationDomain: () => domain,
            verifyExecutionReceipt: scenario === "no-verifier" ? undefined : () => true,
          },
          signJobForDispatch({ job }) {
            assert(claimed);
            assert.deepEqual(job.deploymentDestinationOperation, {
              version: 1, operationId: reserved[2], mutationDomainSha256: domain, ownerClaimId: job.claimId,
            });
            assert(hasMatchingDeploymentDestinationOperation(job));
            if (scenario === "signing-failure") throw new Error("signing failed");
            return job;
          },
        },
      });
      if (scenario === "signing-failure") {
        await assert.rejects(poll(), /signing failed/);
        assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
      } else {
        const polled = await poll();
        assert.equal(polled.jobs.length, scenario === "success" ? 1 : 0);
        assert.equal(claimed, scenario === "success");
        assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
      }
    }
  });

  it("derives the IIS reassociation guard from the registration rather than job payload", async () => {
    const target={type:"windows-iis",reference:"example.com",store:"My",binding:{site:"Default Web Site",port:443,address:"192.0.2.10"}};
    const row={id:42,workspace_id:WORKSPACE_A,operation:"renew",subject_type:"managed_certificate",subject_id:"cert-1",
      payload:{target,iisReassociationGuard:false},executor_kind:"agent"};
    const dbPool=createMockPool(sql=>{
      if(sql.includes("SELECT last_sequence")) return {rows:[{last_sequence:0}]};
      if(sql.includes("SET last_seen_at = NOW()")) return {rows:[]};
      if(sql.includes("SELECT declared_target_selectors")) return {rows:[{platform:"win32",declared_target_selectors:["example.com"],
        declared_capabilities:["iis-explicit-ip-v1"],capabilities_updated_at:new Date().toISOString()}]};
      if(sql.includes("FOR UPDATE SKIP LOCKED")) return {rows:[row]};
      if(sql.includes("SET status = 'claimed'")) return {rows:[{...row,claim_id:"claim-1",attempt_count:1,lease_expires_at:new Date(Date.now()+900000)}]};
      if(sql.includes("error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE'")) return {rows:[],rowCount:1};
      throw new Error(`unexpected query: ${sql}`);
    });
    dbPool.state.iisReassociationRequiresAbsence=true;
    const result=await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE});
    assert.equal(result.jobs.length,1);
    assert.deepEqual(result.jobs[0].iisReassociationGuard,{fingerprintSha256:"a".repeat(64),site:"Default Web Site",port:443,address:"192.0.2.10",store:"My"});
    for (const mismatch of [{address:"192.0.2.20"},{site:"Other Site"},{port:444}]) {
      row.payload.deploymentTargets=[{...target,binding:{...target.binding,...mismatch}}];
      const rejected=await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE});
      assert.equal(rejected.jobs.length,0);
      assert.match(dbPool.state.queries.findLast(q=>q.text.includes("error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE'")).params[1],/deployment target differs/);
    }
    row.payload.deploymentTargets=[{...target,store:"WebHosting"}];
    assert.equal((await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE})).jobs.length,0);
    delete row.payload.deploymentTargets;
    row.payload.target={...target,binding:{...target.binding,address:"192.0.2.20"}};
    assert.equal((await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE})).jobs.length,0);
    row.payload.target=target;
    dbPool.state.iisReassociationRequiresAbsence=false;
    row.payload.iisReassociationGuard=true;
    const forged=await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE});
    assert.equal(Object.hasOwn(forged.jobs[0],"iisReassociationGuard"),false);
    dbPool.state.iisReassociationRequiresAbsence=true;
    row.payload.target={...target,binding:{...target.binding,address:"*"}};
    const rejected=await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE});
    assert.equal(rejected.jobs.length,0);
    assert.match(dbPool.state.queries.findLast(q=>q.text.includes("error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE'")).params[1],/former IIS binding/);
    row.operation="reload";
    row.payload.target=target;
    const unsupported=await claimJobs({dbPool,agent:agentFixture(),body:{supportedActions:["reload"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE});
    assert.equal(unsupported.jobs.length,0);
    assert.match(dbPool.state.queries.findLast(q=>q.text.includes("error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE'")).params[1],/supports renewal and enrollment continuation only/);
  });

  it("rejects only the unsafe reassociation job and continues signing the batch", async () => {
    const target={type:"windows-iis",reference:"example.com",store:"My",binding:{site:"Default Web Site",port:443,address:"*"}};
    const rows=[{id:42,workspace_id:WORKSPACE_A,operation:"renew",subject_type:"managed_certificate",subject_id:"guarded",payload:{target},executor_kind:"agent"},
      {id:43,workspace_id:WORKSPACE_A,operation:"renew",subject_type:"managed_certificate",subject_id:"normal",payload:{target},executor_kind:"agent"}];
    const dbPool=createMockPool((sql,params)=>{
      if(sql.includes("SELECT last_sequence")) return {rows:[{last_sequence:0}]};
      if(sql.includes("SET last_seen_at = NOW()")) return {rows:[]};
      if(sql.includes("SELECT declared_target_selectors")) return {rows:[{platform:"win32",declared_target_selectors:["example.com"],declared_capabilities:[],capabilities_updated_at:new Date().toISOString()}]};
      if(sql.includes("FOR UPDATE SKIP LOCKED")) return {rows};
      if(sql.includes("SET status = 'claimed'")) return {rows:[{...rows.find(row=>row.id===params[0]),claim_id:`claim-${params[0]}`,attempt_count:1,lease_expires_at:new Date(Date.now()+900000)}]};
      if(sql.includes("error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE'")) return {rows:[],rowCount:1};
      throw new Error(`unexpected query: ${sql}`);
    });
    dbPool.state.iisGuardByCertificate={guarded:true,normal:false};
    const result=await claimJobs({dbPool,agent:agentFixture(),body:{maxJobs:2,supportedActions:["renew"]},env:{CERTOPS_AGENT_LOG_STORAGE_ENABLED:"false"},deps:CLAIM_DEPS_BASE});
    assert.deepEqual(result.jobs.map(job=>job.jobId),["43"]);
    assert.equal(dbPool.state.queries.filter(q=>q.text.includes("error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE'")).length,1);
  });

  it("does not claim a persisted store-only job before the executor is qualified", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) return { rows: [{ last_sequence: 0 }] };
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return { rows: [{
          declared_target_selectors: ["app.example.com"],
          declared_command_profile_names: [],
          supported_dns_providers: [],
          declared_capabilities: ["windows-store-only-acme-v1"],
          capabilities_updated_at: new Date().toISOString(),
          platform: "win32",
        }] };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        return { rows: [{
          id: 42,
          workspace_id: WORKSPACE_A,
          operation: "renew",
          subject_type: "certificate",
          subject_id: "cert-1",
          executor_kind: "agent",
          payload: { target: { type: "windows-cert-store", reference: "app.example.com", store: "My" } },
        }] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    const result = await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: { CERTOPS_AGENT_LOG_STORAGE_ENABLED: "false" },
      deps: CLAIM_DEPS_BASE,
    });
    assert.equal(result.jobs.length, 0);
    assert.equal(dbPool.state.queries.some((q) => q.text.includes("SET status = 'claimed'")), false);
  });

  it("does not claim an explicit-IP IIS job without the qualified capability", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) return { rows: [{ last_sequence: 0 }] };
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) return { rows: [{
        declared_target_selectors: ["app.example.com"], declared_command_profile_names: [],
        supported_dns_providers: [], declared_capabilities: [],
        capabilities_updated_at: new Date().toISOString(), platform: "win32",
      }] };
      if (sql.includes("FOR UPDATE SKIP LOCKED")) return { rows: [{
        id: 42, workspace_id: WORKSPACE_A, operation: "renew", subject_type: "certificate",
        subject_id: "cert-1", executor_kind: "agent", required_target_selector: "app.example.com",
        payload: { target: { type: "windows-iis", reference: "app.example.com",
          binding: { site: "Default Web Site", port: 443, address: "192.0.2.10" } } },
      }] };
      throw new Error(`unexpected query: ${sql}`);
    });
    const result = await claimJobs({ dbPool, agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: { CERTOPS_AGENT_LOG_STORAGE_ENABLED: "false" }, deps: CLAIM_DEPS_BASE });
    assert.equal(result.jobs.length, 0);
    assert.equal(dbPool.state.queries.some(q => q.text.includes("SET status = 'claimed'")), false);
  });

  it("claims pending jobs, sets lease fields, and returns signed payloads", async () => {
    let livenessUpdates = 0;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        // Legacy (sequence-less) poll from an agent that never sequenced.
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) {
        livenessUpdates += 1;
        assert.equal(params[0], "agent-row-1");
        assert.match(sql, /status <> 'retired'/);
        return { rows: [] };
      }
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: ["*.example.com"],
              declared_command_profile_names: ["nginx-reload"],
              supported_dns_providers: ["route53"],
              declared_capabilities: [JOB_LOG_STREAM_CAPABILITY],
              capabilities_updated_at: new Date().toISOString(),
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        assert.equal(params[0], WORKSPACE_A);
        assert.deepEqual(params[1], ["renew"]);
        assert.equal(params[2], "agent-row-1");
        assert.match(sql, /executor_kind = 'agent'/);
        assert.equal(params[6], 2);
        return {
          rows: [
            {
              id: 42,
              workspace_id: WORKSPACE_A,
              operation: "renew",
              subject_type: "certificate",
              subject_id: "cert-1",
              payload: { domain: "example.com" },
              executor_kind: "agent",
            },
          ],
        };
      }
      if (sql.includes("SET status = 'claimed'")) {
        assert.match(sql, /claimed_by_agent_id = \$2/);
        assert.match(sql, /claim_id = gen_random_uuid\(\)/);
        assert.match(sql, /lease_expires_at = NOW\(\) \+ make_interval/);
        assert.match(sql, /attempt_count = attempt_count \+ 1/);
        assert.equal(params[1], "agent-row-1");
        assert.equal(params[2], 900);
        return {
          rows: [
            {
              id: 42,
              claim_id: "claim-uuid-1",
              lease_expires_at: new Date("2026-07-22T10:15:00.000Z"),
              attempt_count: 1,
              operation: "renew",
              subject_type: "certificate",
              subject_id: "cert-1",
              payload: { domain: "example.com" },
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 2, supportedActions: ["renew"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });

    assert.equal(result.jobs.length, 1);
    const job = result.jobs[0];
    assert.equal(job.jobId, "42");
    assert.equal(job.claimId, "claim-uuid-1");
    assert.equal(
      job.attemptId,
      "claim-uuid-1",
      "dispatch payload must carry a server-assigned attemptId mirroring claimId",
    );
    assert.equal(job.action, "renew");
    assert.equal(job.domain, "example.com");
    assert.equal(job.nonce, "n-1");
    assert.equal(job.signature, "sig");
    assert.equal(job.signingKeyId, "key-1");
    assert.equal(
      livenessUpdates,
      1,
      "claiming must advance the agent's last_seen_at (liveness signal)",
    );
    assert.equal(result.logStreams.length, 1);
    assert.equal(result.logStreams[0].enabled, true);
    assert.ok(
      dbPool.state.queries.some((q) => q.text === "SAVEPOINT agent_log_stream"),
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("distinguishes stale log capabilities from a missing declaration", () => {
    const caps = { declared_capabilities: JSON.stringify([JOB_LOG_STREAM_CAPABILITY]) };
    const stale = { streamingEnabled: false, disabledReason: "capability_stale" };
    assert.deepEqual(dispatchTest.logStreamPolicy(caps, {}), stale);
    assert.deepEqual(dispatchTest.logStreamPolicy({ ...caps, capabilities_updated_at: "invalid" }, {}), stale);
    assert.deepEqual(dispatchTest.logStreamPolicy({ declared_capabilities: [] }, {}), {
      streamingEnabled: false, disabledReason: "capability_not_declared",
    });
  });

  it("returns log stream offers for fresh, stale, incapable, and storage-off agents", async () => {
    const cases = [
      {
        label: "capable",
        capabilityRows: {
          declared_capabilities: [JOB_LOG_STREAM_CAPABILITY],
          capabilities_updated_at: new Date().toISOString(),
        },
        env: {},
        expectEnabled: true,
        expectOpenSavepoint: true,
      },
      {
        label: "stale",
        capabilityRows: {
          declared_capabilities: [JOB_LOG_STREAM_CAPABILITY],
          capabilities_updated_at: new Date(0).toISOString(),
        },
        env: {},
        expectEnabled: false,
        expectOpenSavepoint: true,
        reason: "capability_stale",
      },
      {
        label: "incapable",
        reason: "capability_not_declared",
        capabilityRows: {},
        env: {},
        expectEnabled: false,
        expectOpenSavepoint: true,
      },
      {
        label: "storage-off",
        capabilityRows: {
          declared_capabilities: [JOB_LOG_STREAM_CAPABILITY],
          capabilities_updated_at: new Date().toISOString(),
        },
        env: { CERTOPS_AGENT_LOG_RETENTION_DAYS: "0" },
        expectEnabled: false,
        expectOpenSavepoint: false,
      },
    ];

    for (const testCase of cases) {
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("SELECT last_sequence")) {
          return { rows: [{ last_sequence: 0 }] };
        }
        if (sql.includes("SET last_seen_at = NOW()")) {
          return { rows: [] };
        }
        if (sql.includes("SELECT declared_target_selectors")) {
          return {
            rows: [
              {
                declared_target_selectors: [],
                declared_command_profile_names: [],
                supported_dns_providers: [],
                ...testCase.capabilityRows,
              },
            ],
          };
        }
        if (sql.includes("FOR UPDATE SKIP LOCKED")) {
          return {
            rows: [
              {
                id: 42,
                workspace_id: WORKSPACE_A,
                operation: "renew",
                subject_type: "certificate",
                subject_id: "cert-1",
                payload: { domain: "example.com" },
                executor_kind: "agent",
              },
            ],
          };
        }
        if (sql.includes("SET status = 'claimed'")) {
          return {
            rows: [
              {
                id: 42,
                claim_id: "claim-uuid-1",
                lease_expires_at: new Date("2026-07-22T10:15:00.000Z"),
                attempt_count: 1,
                operation: "renew",
                subject_type: "certificate",
                subject_id: "cert-1",
                payload: { domain: "example.com" },
              },
            ],
          };
        }
        throw new Error(`unexpected query (${testCase.label}): ${sql}`);
      });

      const result = await claimJobs({
        dbPool,
        agent: agentFixture(),
        body: { maxJobs: 1, supportedActions: ["renew"] },
        env: testCase.env,
        deps: CLAIM_DEPS_BASE,
      });

      assert.equal(result.jobs.length, 1, testCase.label);
      assert.equal(result.logStreams.length, 1, testCase.label);
      assert.equal(result.logStreams[0].enabled, testCase.expectEnabled, testCase.label);
      assert.equal(Object.hasOwn(result.logStreams[0], "disabledReason"), false);
      const insert = dbPool.state.queries.find(q => q.text.includes("INSERT INTO certops_agent_log_stream"));
      assert.equal(Boolean(insert), testCase.expectOpenSavepoint, testCase.label);
      if (insert) assert.equal(insert.params[6], testCase.reason ?? null, testCase.label);
      assert.equal(
        dbPool.state.queries.some((q) => q.text === "SAVEPOINT agent_log_stream"),
        testCase.expectOpenSavepoint,
        testCase.label,
      );
    }
  });

  it("honors CERTOPS_JOB_LEASE_SECONDS from env", async () => {
    let leaseParam = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) {
        return { rows: [] };
      }
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        return {
          rows: [{ id: 1, operation: "renew", payload: {}, executor_kind: "agent" }],
        };
      }
      if (sql.includes("SET status = 'claimed'")) {
        leaseParam = params[2];
        return {
          rows: [
            {
              id: 1,
              claim_id: "c",
              lease_expires_at: new Date(),
              attempt_count: 1,
              operation: "renew",
              payload: {},
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: { CERTOPS_JOB_LEASE_SECONDS: "120" },
      deps: CLAIM_DEPS_BASE,
    });
    assert.equal(leaseParam, 120);
  });

  it("propagates the workspace kill switch and claims nothing", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      throw new Error(`no job query expected, got: ${sql}`);
    });
    await assert.rejects(
      claimJobs({
        dbPool,
        agent: agentFixture(),
        body: { maxJobs: 1, supportedActions: ["renew"] },
        env: {},
        deps: {
          ...CLAIM_DEPS_BASE,
          lockWorkspaceForCertOpsSideEffect: async () => {
            const error = new Error("paused");
            error.code = "CERTOPS_WORKSPACE_PAUSED";
            throw error;
          },
        },
      }),
      (error) => error.code === "CERTOPS_WORKSPACE_PAUSED",
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  // The local permit, retained transport request and SQL are simulated. The
  // actual credential fence, pause writer, workspace admission and claim service
  // run here; this does not exercise HTTP auth, SCM or PostgreSQL concurrency.
  for (const pauseBeforeApiAdmission of [false, true]) {
    it(
      pauseBeforeApiAdmission
        ? "denies a queued observed claim after a trusted workspace pause commits"
        : "still admits a queued observed claim when observer loss is invisible to the API",
      async () => {
        let committedPaused = false;
        let transactionPaused = false;
        let observationLive = true;
        let claims = 0;
        let signatures = 0;
        let selections = 0;
        let offered = false;
        const order = [];
        const selectedJob = {
          id: 42,
          workspace_id: WORKSPACE_A,
          operation: "renew",
          subject_type: "certificate",
          subject_id: "cert-1",
          payload: { domain: "example.com" },
          executor_kind: "agent",
        };
        const dbPool = createMockPool((sql, params) => {
          if (sql.includes("SET last_sequence")) {
            return { rows: [{ id: "agent-row-1" }] };
          }
          if (sql.includes("FROM workspaces")) {
            assert.equal(params[0], WORKSPACE_A);
            if (sql.includes("FOR SHARE")) {
              assert.match(sql, /FOR SHARE SKIP LOCKED/);
              order.push("api-workspace-authority");
              assert.equal(observationLive, false);
            } else {
              assert.match(sql, /FOR UPDATE/);
            }
            return { rows: [{ id: WORKSPACE_A, certops_paused: committedPaused,
              certops_require_approval_always: false }] };
          }
          if (sql.includes("UPDATE workspaces")) {
            transactionPaused = params[0];
            return { rows: [] };
          }
          if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
          if (sql.includes("SELECT declared_target_selectors")) {
            return { rows: [{ declared_target_selectors: ["*.example.com"],
              declared_command_profile_names: [], supported_dns_providers: [] }] };
          }
          if (sql.includes("FOR UPDATE SKIP LOCKED")) {
            selections++;
            return { rows: [selectedJob] };
          }
          if (sql.includes("SET status = 'claimed'")) {
            claims++;
            return { rows: [{ ...selectedJob, status: "claimed", claim_id: "claim-uuid-1",
              lease_expires_at: new Date("2026-07-22T10:15:00.000Z"), attempt_count: 1 }] };
          }
          throw new Error("Unexpected queued-claim SQL: " + sql);
        });
        // Expose a pause to the queued request only after its writer commits.
        // The fake client models commit visibility, not real database locking.
        const query = dbPool.client.query;
        dbPool.client.query = async (sql, params) => {
          const command = sql.trim().toUpperCase();
          if (command === "BEGIN") transactionPaused = committedPaused;
          const result = await query(sql, params);
          if (command === "COMMIT") {
            if (!committedPaused && transactionPaused) order.push("trusted-pause-committed");
            committedPaused = transactionPaused;
          }
          if (command === "ROLLBACK") transactionPaused = committedPaused;
          return result;
        };
        dbPool.query = dbPool.client.query;

        const agent = agentFixture(); // Starts after successful credential auth.
        let releaseRequest;
        const held = new Promise((resolve) => { releaseRequest = resolve; });
        const queuedRequest = (async () => {
          assert.equal(observationLive, true);
          order.push("local-permit-before-queue");
          await held;
          order.push("api-entry");
          const result = await claimJobsImpl({
            dbPool, agent, envelope: { sequence: 1 },
            body: { maxJobs: 1, supportedActions: ["renew"] },
            env: { CERTOPS_AGENT_LOG_STORAGE_ENABLED: "false" },
            deps: {
              ...CLAIM_DEPS_BASE,
              lockWorkspaceForCertOpsSideEffect: (options) => lockWorkspaceForCertOpsSideEffect({
                ...options, env: { CERTOPS_ENABLED: "true" },
              }),
              signJobForDispatch: async (options) => {
                signatures++;
                assert.equal(options.client, dbPool.client);
                return CLAIM_DEPS_BASE.signJobForDispatch(options);
              },
            },
          });
          offered = true;
          return result;
        })();
        const outcome = queuedRequest.then((result) => ({ result }), (error) => ({ error }));
        try {
          assert.deepEqual(dbPool.state.transaction, []);
          observationLive = false;
          order.push("simulated-observer-loss");
          if (pauseBeforeApiAdmission) {
            await setWorkspaceCertOpsPauseState({ dbPool, workspaceId: WORKSPACE_A,
              certOpsPaused: true, reason: "Qualification observer unavailable", actorUserId: 1,
              env: { CERTOPS_ENABLED: "true" } });
            assert.equal(committedPaused, true);
            assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
            assert.deepEqual(dbPool.state.audits.map((audit) => audit.action), ["CERTOPS_WORKSPACE_PAUSED"]);
          }
          const claimTransactionStart = dbPool.state.transaction.length;
          releaseRequest();
          const settled = await outcome;
          assert.ok(order.indexOf("simulated-observer-loss") < order.indexOf("api-entry"));
          assert.ok(order.indexOf("api-entry") < order.indexOf("api-workspace-authority"));
          if (pauseBeforeApiAdmission) {
            assert.equal(settled.error?.code, "CERTOPS_WORKSPACE_PAUSED");
            assert.equal(settled.result, undefined);
            assert.equal(offered, false);
            assert.equal(selections, 0);
            assert.equal(claims, 0);
            assert.equal(signatures, 0);
            assert.ok(order.indexOf("trusted-pause-committed") < order.indexOf("api-workspace-authority"));
            assert.deepEqual(dbPool.state.transaction.slice(claimTransactionStart), ["BEGIN", "ROLLBACK"]);
            assert.equal(dbPool.state.queries.some(({ text }) => /certops_agent_log_job_state|certops_agent_log_stream/.test(text)), false);
          } else {
            assert.equal(settled.error, undefined);
            assert.equal(committedPaused, false);
            assert.equal(offered, true);
            assert.equal(selections, 1);
            assert.equal(claims, 1);
            assert.equal(signatures, 1);
            assert.equal(settled.result.jobs[0].jobId, "42");
            assert.deepEqual(dbPool.state.transaction.slice(claimTransactionStart), ["BEGIN", "COMMIT"]);
          }
          assert.equal(dbPool.state.released, true);
        } finally {
          releaseRequest();
          await outcome;
        }
      },
    );
  }

  it("returns an empty set without selecting when supportedActions is empty", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) {
        return { rows: [] };
      }
      throw new Error(`no job query expected, got: ${sql}`);
    });
    const result = await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 4, supportedActions: [] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });
    assert.deepEqual(result, { jobs: [], logStreams: [] });
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("rejects a sequence regression before locking the workspace or claiming", async () => {
    let workspaceLocked = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SET last_sequence")) {
        return { rows: [] };
      }
      throw new Error(`no job query expected, got: ${sql}`);
    });
    await assert.rejects(
      claimJobs({
        dbPool,
        agent: agentFixture(),
        envelope: { sequence: 1 },
        body: { maxJobs: 1, supportedActions: ["renew"] },
        env: {},
        deps: {
          ...CLAIM_DEPS_BASE,
          lockWorkspaceForCertOpsSideEffect: async () => {
            workspaceLocked = true;
            return { locked: true };
          },
        },
      }),
      (error) => error.code === CERTOPS_AGENT_SEQUENCE_REGRESSION,
    );
    assert.equal(workspaceLocked, false);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("accepts an increasing sequence and proceeds with the claim", async () => {
    let casParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SET last_sequence")) {
        casParams = params;
        return { rows: [{ id: "agent-row-1" }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) {
        return { rows: [] };
      }
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    const result = await claimJobs({
      dbPool,
      agent: agentFixture(),
      envelope: { sequence: 9 },
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });
    assert.deepEqual(result, { jobs: [], logStreams: [] });
    assert.deepEqual(casParams, ["agent-row-1", 9]);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("claims eligible initial issuance and publication using the signed 'renew' wire action", async (t) => {
    const cases = [
      { name: "host-local issuance", platform: "linux" },
      { name: "Vault publication", platform: "linux", provider: "vault-kv2" },
      { name: "qualified Windows OpenBao publication", platform: "win32", provider: "openbao-kv2", windowsQualified: true },
      { name: "unqualified Windows OpenBao publication", platform: "win32", provider: "openbao-kv2", eligible: false },
      { name: "Windows publication with unsupported ACME runner", platform: "win32", provider: "openbao-kv2",
        windowsQualified: true, acmeKind: "certbot", eligible: false },
    ];
    for (const { name, platform, provider, windowsQualified, acmeKind = "acme.sh", eligible = true } of cases)
      await t.test(
        name,
        async (t) => {
          const publication = {
            type: provider,
            groupId: "22222222-2222-4222-8222-222222222222",
            materialVersionId: "33333333-3333-4333-8333-333333333333",
            materialStoreRef: "customer",
          };
          const payload = {
            certificateId: "mc-issue-1",
            ...(provider ? { publication, keyMode: "vault-managed", acmeKind,
              target: { type: "domain", reference: "issue.example.test" } } : {}),
          };
          let checkedPublication = 0;
          t.mock.method(
            require("../../apps/api/services/certops/materialDistribution"),
            "resolveDistributionJobDefaults",
            async (options) => {
              assert.equal(options.operation, "issue");
              assert.deepEqual(options.payload.publication, publication);
              checkedPublication++;
              return options;
            },
          );
          // Regression for a bug where the claim query compared the raw
          // operation column ('issue') against the agent's declared wire actions
          // (which never include 'issue', since it is a control-plane-only
          // concept per ADR-0008), so issue jobs could never be claimed by any
          // agent and stayed 'pending' forever.
          const dbPool = createMockPool((sql, params) => {
            if (sql.includes("SELECT last_sequence")) {
              return { rows: [{ last_sequence: 0 }] };
            }
            if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
            if (sql.includes("SELECT declared_target_selectors")) {
              return {
                rows: [
                  {
                    platform,
                    declared_target_selectors: [],
                    declared_command_profile_names: [],
                    supported_dns_providers: [],
                    declared_capabilities: [
                      "evidence-claim-binding-v1",
                      "signed-payload-b64-v1",
                      "certificate-publication-v1",
                      ...(provider ? [`material-store-${provider}-v1`] : []),
                      ...(windowsQualified ? ["windows-openbao-publication-v1"] : []),
                    ],
                    capabilities_updated_at: new Date().toISOString(),
                  },
                ],
              };
            }
            if (sql.includes("FOR UPDATE SKIP LOCKED")) {
              // The agent only ever declares wire actions, never "issue" itself;
              // the query must translate the stored operation before comparing.
              assert.match(
                sql,
                /CASE operation WHEN 'issue' THEN 'renew' ELSE operation END\)\s*=\s*ANY/,
              );
              assert.deepEqual(params[1], ["renew"]);
              return {
                rows: [
                  {
                    id: "job-issue-1",
                    operation: "issue",
                    workspace_id: WORKSPACE_A,
                    assigned_agent_id: "agent-row-1",
                    subject_type: "managed_certificate",
                    subject_id: "mc-issue-1",
                    payload,
                    executor_kind: "agent",
                  },
                ],
              };
            }
            if (sql.includes("SET status = 'claimed'")) {
              return {
                rows: [
                  {
                    id: "job-issue-1",
                    claim_id: "claim-issue-1",
                    workspace_id: WORKSPACE_A,
                    assigned_agent_id: "agent-row-1",
                    lease_expires_at: new Date("2026-07-22T10:15:00.000Z"),
                    attempt_count: 1,
                    operation: "issue",
                    subject_type: "managed_certificate",
                    subject_id: "mc-issue-1",
                    payload,
                  },
                ],
              };
            }
            throw new Error(`unexpected query: ${sql}`);
          });

          const result = await claimJobs({
            dbPool,
            agent: agentFixture(),
            body: { maxJobs: 1, supportedActions: ["renew"] },
            env: {},
            deps: CLAIM_DEPS_BASE,
          });

          assert.equal(result.jobs.length, eligible ? 1 : 0);
          assert.equal(checkedPublication, provider && eligible ? 1 : 0);
          if (!eligible) return;
          assert.equal(
            result.jobs[0].action,
            "renew",
            "issue jobs must dispatch to the agent as the 'renew' wire action",
          );
          if (provider)
            assert.deepEqual(result.jobs[0].publication, publication);
        },
      );
  });

  // An AD CS continuation row as the claim SELECT returns it (enrollment_id set).
  function adcsContinuationClaimPool(capabilityRow, seen) {
    return createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) return { rows: [{ last_sequence: 0 }] };
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) return { rows: [capabilityRow] };
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        seen.prefilter = params[10];
        return {
          rows: [
            {
              id: 77,
              workspace_id: WORKSPACE_A,
              operation: "continue-enrollment",
              subject_type: "managed_certificate",
              subject_id: "cert-adcs-1",
              payload: { certificateId: "cert-adcs-1" },
              executor_kind: "agent",
              enrollment_id: "enrollment-1",
              subject_is_provisioning: false,
            },
          ],
        };
      }
      if (sql.includes("SET status = 'claimed'")) {
        seen.claimed = true;
        return {
          rows: [
            {
              id: 77,
              status: "claimed",
              claim_id: "claim-adcs-1",
              lease_expires_at: new Date("2026-07-22T10:15:00.000Z"),
              attempt_count: 1,
              operation: "continue-enrollment",
              subject_type: "managed_certificate",
              subject_id: "cert-adcs-1",
              payload: { certificateId: "cert-adcs-1" },
              enrollment_id: "enrollment-1",
            },
          ],
        };
      }
      if (sql.includes("SELECT state FROM certificate_enrollments")) {
        return { rows: [{ state: "pending_issuance" }] };
      }
      if (sql.includes("certificate_enrollments")) {
        seen.enrollmentLookup = true;
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
  }

  const adcsCapabilityRow = (declaredCapabilities, updatedAt) => ({
    declared_target_selectors: [],
    declared_command_profile_names: [],
    supported_dns_providers: [],
    declared_capabilities: declaredCapabilities,
    capabilities_updated_at: updatedAt,
  });

  it("does not offer or claim an AD CS continuation job without an adcs-enroll-v1 declaration", async () => {
    const seen = {};
    const result = await claimJobs({
      dbPool: adcsContinuationClaimPool(adcsCapabilityRow([], new Date().toISOString()), seen),
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["continue-enrollment"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });

    assert.deepEqual(result.jobs, []);
    assert.equal(seen.prefilter, false, "prefilter must exclude enrollment jobs");
    assert.equal(seen.claimed, undefined, "no claim UPDATE may run");
  });

  it("does not claim an AD CS continuation job when the adcs-enroll-v1 declaration is past the capability epoch", async () => {
    const seen = {};
    const result = await claimJobs({
      dbPool: adcsContinuationClaimPool(
        adcsCapabilityRow(["adcs-enroll-v1"], new Date(Date.now() - 60 * 60 * 1000).toISOString()),
        seen,
      ),
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["continue-enrollment"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });

    assert.deepEqual(result.jobs, []);
    assert.equal(seen.prefilter, false);
    assert.equal(seen.claimed, undefined, "no claim UPDATE may run");
  });

  it("offers an AD CS continuation job under a fresh adcs-enroll-v1 declaration", async () => {
    const seen = {};
    // The claim proceeds to load the bound enrollment. The fixture has none,
    // so dispatch stops there; reaching that lookup proves the gate passed.
    await assert.rejects(
      claimJobs({
        dbPool: adcsContinuationClaimPool(
          adcsCapabilityRow(["adcs-enroll-v1"], new Date().toISOString()),
          seen,
        ),
        agent: agentFixture(),
        body: { maxJobs: 1, supportedActions: ["continue-enrollment"] },
        env: {},
        deps: CLAIM_DEPS_BASE,
      }),
      { code: "CERTOPS_AGENT_JOB_NOT_FOUND" },
    );

    assert.equal(seen.prefilter, true);
    assert.equal(seen.claimed, true);
    assert.equal(seen.enrollmentLookup, true);
  });

  it("excludes controller-lane jobs from agent claims", async () => {
    let claimSql = null;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        claimSql = sql;
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["deploy"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });
    assert.match(claimSql, /executor_kind = 'agent'/);
  });

  it("attaches public certificate PEM and hash for deploy jobs", async () => {
    const pem =
      "-----BEGIN CERTIFICATE-----\nMIIBdeploy\n-----END CERTIFICATE-----\n";
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        return {
          rows: [
            {
              id: "job-deploy-1",
              operation: "deploy",
              subject_type: "managed_certificate",
              subject_id: "mc-1",
              payload: { certPath: "/etc/ssl/cert.pem" },
              executor_kind: "agent",
            },
          ],
        };
      }
      if (sql.includes("FROM managed_certificates")) {
        return {
          rows: [
            {
              certificate_pem: pem,
              fingerprint_sha256: "a".repeat(64),
            },
          ],
        };
      }
      if (sql.includes("SET status = 'claimed'")) {
        return {
          rows: [
            {
              id: "job-deploy-1",
              claim_id: "claim-d1",
              lease_expires_at: new Date("2026-07-22T10:15:00.000Z"),
              attempt_count: 1,
              operation: "deploy",
              subject_type: "managed_certificate",
              subject_id: "mc-1",
              payload: { certPath: "/etc/ssl/cert.pem" },
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["deploy"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });
    assert.equal(result.jobs.length, 1);
    assert.equal(result.jobs[0].certificatePem, pem.trim());
    assert.equal(typeof result.jobs[0].certificatePemSha256, "string");
    assert.equal(result.jobs[0].certificatePemSha256.length, 64);
    assert.equal(result.jobs[0].target.fingerprintSha256, "a".repeat(64));
  });

  it("blocks deploy jobs when public certificate inventory is missing", async () => {
    let blocked = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        return {
          rows: [
            {
              id: "job-deploy-2",
              operation: "deploy",
              subject_type: "managed_certificate",
              subject_id: "mc-missing",
              payload: {},
              executor_kind: "agent",
            },
          ],
        };
      }
      if (sql.includes("FROM managed_certificates")) {
        return { rows: [] };
      }
      if (sql.includes("SET status = 'blocked'")) {
        blocked = true;
        assert.equal(sql.includes("error_code"), true);
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["deploy"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });
    assert.deepEqual(result, { jobs: [], logStreams: [] });
    assert.equal(blocked, true);
  });

  it("rejects claim when compatibilityState is blocked and does not assign jobs", async () => {
    let claimed = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence") || sql.includes("SET last_sequence")) {
        return { rows: [{ last_sequence: 0, id: "agent-row-1" }] };
      }
      if (sql.includes("SET status = 'claimed'")) {
        claimed = true;
        return { rows: [] };
      }
      throw new Error(`no job claim expected, got: ${sql}`);
    });

    await assert.rejects(
      claimJobs({
        dbPool,
        agent: agentFixture({ protocolVersion: "0.0.1", agentVersion: "0.0.1" }),
        body: { maxJobs: 1, supportedActions: ["renew"] },
        env: {
          CERTOPS_AGENT_MIN_PROTOCOL_VERSION: "1.0.0",
          CERTOPS_AGENT_MAX_PROTOCOL_VERSION: "1.999.999",
          CERTOPS_AGENT_MIN_AGENT_VERSION: "0.10.0",
          CERTOPS_AGENT_MAX_AGENT_VERSION: "99.999.999",
        },
        deps: CLAIM_DEPS_BASE,
      }),
      (error) =>
        error.code === CERTOPS_AGENT_COMPATIBILITY_BLOCKED &&
        /compatibility policy/i.test(error.message),
    );
    assert.equal(claimed, false);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("allows claim for outdated (not blocked) agents", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence") || sql.includes("SET last_sequence")) {
        return { rows: [{ last_sequence: 0, id: "agent-row-1" }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) return { rows: [] };
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await claimJobs({
      dbPool,
      agent: agentFixture({ agentVersion: "0.1.0" }),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: {
        CERTOPS_AGENT_MIN_PROTOCOL_VERSION: "1.0.0",
        CERTOPS_AGENT_MAX_PROTOCOL_VERSION: "1.999.999",
        CERTOPS_AGENT_MIN_AGENT_VERSION: "0.1.0",
        CERTOPS_AGENT_MAX_AGENT_VERSION: "0.5.0",
      },
      deps: CLAIM_DEPS_BASE,
    });
    assert.deepEqual(result, { jobs: [], logStreams: [] });
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("allows claim for compatible agents at the minimum protocol floor", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence") || sql.includes("SET last_sequence")) {
        return { rows: [{ last_sequence: 0, id: "agent-row-1" }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) return { rows: [] };
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await claimJobs({
      dbPool,
      agent: agentFixture({ protocolVersion: "1.0.0", agentVersion: "0.10.0" }),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: {
        CERTOPS_AGENT_MIN_PROTOCOL_VERSION: "1.0.0",
        CERTOPS_AGENT_MAX_PROTOCOL_VERSION: "1.999.999",
        CERTOPS_AGENT_MIN_AGENT_VERSION: "0.10.0",
        CERTOPS_AGENT_MAX_AGENT_VERSION: "99.999.999",
      },
      deps: CLAIM_DEPS_BASE,
    });
    assert.deepEqual(result, { jobs: [], logStreams: [] });
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  // ADR-0012 decision 17: capability-gated selection must fail closed on a
  // stale or never-asserted capabilities_updated_at, even though the array
  // itself still lists the capability. Exercised here at the wiring level
  // (claimJobs reads capabilities_updated_at and calls hasFreshCapability);
  // the SQL-predicate-level behavior (which rows the real database actually
  // selects) is covered against a real database in
  // tests/integration/certops-issuance-claim-gating.test.js.
  it("treats a stale capabilities_updated_at as gate-failing, so canBindEvidenceToClaim is false even though the array still lists the capability", async () => {
    let claimParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
              declared_capabilities: [dispatchTest.EVIDENCE_CLAIM_BINDING_CAPABILITY],
              // Older than the default 10-minute freshness bound.
              capabilities_updated_at: new Date(
                Date.now() - 11 * 60 * 1000,
              ),
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        claimParams = params;
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });

    // Param index 7 is the canBindEvidenceToClaim boolean bound into the
    // gated-selection predicate (see the SELECT ... FOR UPDATE SKIP LOCKED
    // query in claimJobs).
    assert.equal(claimParams[7], false);
  });

  it("treats a fresh capabilities_updated_at as gate-passing when the capability is present", async () => {
    let claimParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
              declared_capabilities: [dispatchTest.EVIDENCE_CLAIM_BINDING_CAPABILITY],
              capabilities_updated_at: new Date(Date.now() - 60 * 1000),
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        claimParams = params;
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });

    assert.equal(claimParams[7], true);
  });

  it("treats a NULL capabilities_updated_at (migrated pre-existing row, never backfilled) as gate-failing", async () => {
    let claimParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
              declared_capabilities: [dispatchTest.EVIDENCE_CLAIM_BINDING_CAPABILITY],
              capabilities_updated_at: null,
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        claimParams = params;
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: {},
      deps: CLAIM_DEPS_BASE,
    });

    assert.equal(claimParams[7], false);
  });

  it("honors a custom CERTOPS_CAPABILITY_FRESHNESS_MS bound from env", async () => {
    let claimParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SET last_seen_at = NOW()")) return { rows: [] };
      if (sql.includes("SELECT declared_target_selectors")) {
        return {
          rows: [
            {
              declared_target_selectors: [],
              declared_command_profile_names: [],
              supported_dns_providers: [],
              declared_capabilities: [dispatchTest.EVIDENCE_CLAIM_BINDING_CAPABILITY],
              // 2 minutes old: passes the default 10-minute bound but fails
              // a tightened 1-minute bound.
              capabilities_updated_at: new Date(Date.now() - 2 * 60 * 1000),
            },
          ],
        };
      }
      if (sql.includes("FOR UPDATE SKIP LOCKED")) {
        claimParams = params;
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    await claimJobs({
      dbPool,
      agent: agentFixture(),
      body: { maxJobs: 1, supportedActions: ["renew"] },
      env: { CERTOPS_CAPABILITY_FRESHNESS_MS: String(60 * 1000) },
      deps: CLAIM_DEPS_BASE,
    });

    assert.equal(claimParams[7], false);
  });
});

describe("agentDispatch.hasFreshCapability (ADR-0012 decision 17)", () => {
  const { hasFreshCapability } = dispatchTest;
  const CAP = "evidence-claim-binding-v1";
  const NOW = Date.parse("2026-08-02T12:00:00.000Z");

  it("is true when the capability is present and its assertion is within the bound", () => {
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: [CAP],
        capabilitiesUpdatedAt: new Date(NOW - 5 * 60 * 1000),
        capability: CAP,
        env: {},
        now: NOW,
      }),
      true,
    );
  });

  it("is false when the capability is absent, regardless of freshness", () => {
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: ["some-other-capability-v1"],
        capabilitiesUpdatedAt: new Date(NOW),
        capability: CAP,
        env: {},
        now: NOW,
      }),
      false,
    );
  });

  it("is false when the assertion is older than the freshness bound (default 10 minutes)", () => {
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: [CAP],
        capabilitiesUpdatedAt: new Date(NOW - (10 * 60 * 1000 + 1)),
        capability: CAP,
        env: {},
        now: NOW,
      }),
      false,
    );
  });

  it("is true right at the freshness bound (just-under passes)", () => {
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: [CAP],
        capabilitiesUpdatedAt: new Date(NOW - (10 * 60 * 1000 - 1)),
        capability: CAP,
        env: {},
        now: NOW,
      }),
      true,
    );
  });

  it("is false when capabilitiesUpdatedAt is null (never asserted since the column existed)", () => {
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: [CAP],
        capabilitiesUpdatedAt: null,
        capability: CAP,
        env: {},
        now: NOW,
      }),
      false,
    );
  });

  it("honors CERTOPS_CAPABILITY_FRESHNESS_MS from env instead of the default", () => {
    const twoMinutesAgo = new Date(NOW - 2 * 60 * 1000);
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: [CAP],
        capabilitiesUpdatedAt: twoMinutesAgo,
        capability: CAP,
        env: { CERTOPS_CAPABILITY_FRESHNESS_MS: String(60 * 1000) },
        now: NOW,
      }),
      false,
      "2 minutes old must fail a tightened 1-minute bound",
    );
    assert.equal(
      hasFreshCapability({
        declaredCapabilities: [CAP],
        capabilitiesUpdatedAt: twoMinutesAgo,
        capability: CAP,
        env: { CERTOPS_CAPABILITY_FRESHNESS_MS: String(5 * 60 * 1000) },
        now: NOW,
      }),
      true,
      "2 minutes old must pass a loosened 5-minute bound",
    );
  });
});

describe("agentDispatch.renewJobLease", () => {
  it("refuses to extend a trust distribution after the CA is observed revoked", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) return { rows: [{ last_sequence: 0 }] };
      if (sql.includes("SELECT id, workspace_id, operation, subject_id, payload, assigned_agent_id, status, claimed_by_agent_id"))
        return { rows: [{ id:"job-1", operation:"distribute-trust", payload:{fingerprintSha256:"a".repeat(64)}, status:"running", claimed_by_agent_id:"agent-row-1", claim_id:"claim-1" }] };
      if (sql.includes("FROM certificate_instances observed")) return { rows: [{ result:{verdict:"revoked",chainStatus:"valid",checkedAt:new Date(Date.now()-60000).toISOString(),validUntil:new Date(Date.now()+60000).toISOString()} }] };
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(renewJobLease({dbPool,agent:agentFixture(),jobId:"job-1",claimId:"claim-1",deps:{extendJobNonceExpiry:async()=>({extended:false})}}), {code:"CERTOPS_AGENT_CERTIFICATE_REVOKED"});
    assert.deepEqual(dbPool.state.transaction,["BEGIN","ROLLBACK"]);
  });

  it("transitions claimed→running, extends lease, and extends the nonce", async () => {
    let extendedNonce = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SELECT id, workspace_id, operation, subject_id, payload, assigned_agent_id, status, claimed_by_agent_id")) {
        return {
          rows: [
            {
              id: "job-1",
              status: "claimed",
              claimed_by_agent_id: "agent-row-1",
              claim_id: "claim-1",
              lease_expires_at: new Date("2026-07-22T10:15:00.000Z"),
            },
          ],
        };
      }
      if (sql.includes("SET status = 'running'")) {
        assert.equal(params[1], 900);
        return {
          rows: [
            {
              id: "job-1",
              status: "running",
              claim_id: "claim-1",
              lease_expires_at: new Date("2026-07-22T10:30:00.000Z"),
              lease_renewed_at: new Date("2026-07-22T10:15:00.000Z"),
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await renewJobLease({
      dbPool,
      agent: agentFixture(),
      jobId: "job-1",
      claimId: "claim-1",
      envelope: {},
      env: {},
      deps: {
        extendJobNonceExpiry: async (opts) => {
          extendedNonce = opts;
          return {
            extended: true,
            expiresAt: "2026-07-22T11:35:00.000Z",
          };
        },
      },
    });

    assert.equal(result.ok, true);
    assert.equal(result.status, "running");
    assert.equal(result.claimId, "claim-1");
    assert.equal(result.nonceExpiresAt, "2026-07-22T11:35:00.000Z");
    assert.equal(extendedNonce.jobId, "job-1");
    assert.equal(extendedNonce.nonceTtlSeconds, 4800);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("rejects lease renew with ownership mismatch", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("SELECT last_sequence")) {
        return { rows: [{ last_sequence: 0 }] };
      }
      if (sql.includes("SELECT id, workspace_id, operation, subject_id, payload, assigned_agent_id, status, claimed_by_agent_id")) {
        return {
          rows: [
            {
              id: "job-1",
              status: "claimed",
              claimed_by_agent_id: "other-agent",
              claim_id: "claim-1",
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      renewJobLease({
        dbPool,
        agent: agentFixture(),
        jobId: "job-1",
        claimId: "claim-1",
        deps: { extendJobNonceExpiry: async () => ({ extended: false }) },
      }),
      (error) => error.code === CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
    );
  });

  it("does not revive a destination lease that expires during policy revalidation", async () => {
    const agent = agentFixture({ agentId: "agent-wire-42" });
    const deploymentDestination = {
      version: 1, zoneRef: "zone-1", destinationKind: "test-appliance", destinationRef: "portal-1",
      materialRef: "material-local", materialRevision: "revision-1", fingerprintSha256: "a".repeat(64),
    };
    const row = {
      id: "job-1", operation: "validate-deployment-destination", status: "running", mode: "real",
      assigned_agent_id: agent.id, claimed_by_agent_id: agent.id, claim_id: "claim-1",
      required_target_selector: deploymentDestination.destinationRef, lease_live: true,
      payload: { deploymentDestination },
    };
    let revalidated = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) return { rows: [row] };
      assert.equal(revalidated, true);
      assert.match(sql, /lease_expires_at = clock_timestamp\(\) \+ make_interval/);
      assert.match(sql, /WHERE id = \$1 AND lease_expires_at > clock_timestamp\(\)/);
      return { rows: [] };
    });
    await assert.rejects(renewJobLease({
      dbPool, agent, jobId: row.id, claimId: row.claim_id,
      deps: {
        deploymentDestinationPolicy: { authorize() { revalidated = true; return true; } },
        extendJobNonceExpiry: () => assert.fail("expired destination nonce must not be extended"),
      },
    }), { code: CERTOPS_AGENT_LEASE_INVALID });
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("requires independent current approval before extending a destination execution lease", async () => {
    const agent = agentFixture({ id: "agent-row-1", agentId: "agent-wire-42" });
    const row = {
      id: "job-1", operation: "execute-deployment-destination", status: "running", mode: "real",
      assigned_agent_id: agent.id, claimed_by_agent_id: agent.id, claim_id: "claim-1",
      required_target_selector: "portal-1", lease_live: true, requested_by_user_id: "requester",
      payload: { deploymentDestination: {
        version: 1, zoneRef: "zone-1", destinationKind: "test-appliance", destinationRef: "portal-1",
        materialRef: "material-local", materialRevision: "revision-2", fingerprintSha256: "a".repeat(64),
      } },
    };
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) return { rows: [row] };
      throw new Error(`unexpected query: ${sql}`);
    });
    const renew = () => renewJobLease({
      dbPool, agent, jobId: row.id, claimId: row.claim_id,
      deps: { deploymentDestinationPolicy: { authorize(context) {
        assert.equal(context.phase, "lease");
        assert.equal(context.jobId, row.id);
        assert.equal(context.requestedByUserId, row.requested_by_user_id);
        assert.equal(context.approvedByUserId, row.approved_by_user_id ?? null);
        return true;
      }, verifyExecutionReceipt: () => true } },
    });
    const denied = { code: "CERTOPS_DESTINATION_VALIDATION_UNAVAILABLE" };
    await assert.rejects(renew(), denied);
    row.approved_at = new Date();
    row.approved_by_user_id = row.requested_by_user_id;
    await assert.rejects(renew(), denied);
    row.approved_by_user_id = "independent-approver";
    row.approved_payload_hash = "invalid";
    row.approved_canonical_intent_hash = "invalid";
    await assert.rejects(renew(), denied);
    assert.equal(dbPool.state.queries.some(({ text }) => text.includes("UPDATE certificate_jobs")), false);
  });

  it("rejects lease renew without claimId", async () => {
    await assert.rejects(
      renewJobLease({
        dbPool: createMockPool(() => ({ rows: [] })),
        agent: agentFixture(),
        jobId: "job-1",
        claimId: "",
      }),
      (error) => error.code === CERTOPS_AGENT_LEASE_INVALID,
    );
  });
});

describe("agentDispatch.ingestResult", () => {
  function lockedJobRow(overrides = {}) {
    return {
      id: 42,
      status: "claimed",
      claimed_by_agent_id: "agent-row-1",
      claim_id: "claim-uuid-1",
      ...overrides,
    };
  }

  function resultBody(overrides = {}) {
    return {
      jobId: "42",
      attemptId: "claim-uuid-1",
      claimId: "claim-uuid-1",
      nonce: "n-1",
      status: "failed",
      errorMessage: "renewal timed out",
      ...overrides,
    };
  }

  it("rejects ownership mismatch with 409-shaped error before consuming the nonce", async () => {
    let nonceConsulted = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ claim_id: "someone-elses-claim" })] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody(),
        deps: {
          consumeNonce: async () => {
            nonceConsulted = true;
            return { consumed: true };
          },
        },
      }),
      (error) => error.code === CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
    );
    assert.equal(nonceConsulted, false);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("rejects expired store claims for AD CS, ACME and proof-only before processing a result", async () => {
    for (const variant of [
      { operation: "renew", enrollment_id: "adcs-enrollment" },
      { operation: "renew", enrollment_id: null },
      { operation: "adcs-installation-proof", enrollment_id: "adcs-enrollment" },
    ]) {
      let nonceConsulted = false;
      const dbPool = createMockPool(sql => {
        if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({ ...variant,
          payload: { target: { type: "windows-cert-store", reference: "host.example.com", store: "My" } }, lease_live: false })] };
        throw new Error(`unexpected query: ${sql}`);
      });
      await assert.rejects(ingestResult({ dbPool, agent: agentFixture(), body: resultBody(),
        deps: { consumeNonce: async () => { nonceConsulted = true; return { consumed: true }; } } }), { code: CERTOPS_AGENT_LEASE_INVALID });
      assert.equal(nonceConsulted, false);
      assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
    }
  });

  it("rejects a replayed nonce", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow()] };
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody(),
        deps: {
          consumeNonce: async () => ({
            consumed: false,
            code: "CERTOPS_NONCE_REPLAYED",
          }),
        },
      }),
      (error) =>
        error.code === CERTOPS_AGENT_RESULT_NONCE_REJECTED &&
        error.replayed === true,
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("persists error_code on terminal failure and clears the lease", async () => {
    let updateParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow()] };
      if (sql.includes("UPDATE certificate_jobs")) {
        updateParams = params;
        assert.match(sql, /lease_expires_at = NULL/);
        assert.match(sql, /completed_at = COALESCE\(completed_at, NOW\(\)\)/);
        return {
          rows: [
            {
              id: 42,
              status: "failed",
              error_code: params[2],
              completed_at: new Date("2026-07-22T10:20:00.000Z"),
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await ingestResult({
      dbPool,
      agent: agentFixture(),
      body: resultBody(),
      deps: { consumeNonce: async () => ({ consumed: true }) },
    });

    assert.equal(result.status, "failed");
    assert.equal(result.errorCode, "AGENT_RESULT_FAILED");
    assert.equal(updateParams[1], "failed");
    assert.equal(updateParams[2], "AGENT_RESULT_FAILED");
    assert.equal(updateParams[3], "renewal timed out");
    const jobUpdateIndex = dbPool.state.queries.findIndex((q) =>
      q.text.includes("UPDATE certificate_jobs"),
    );
    const savepointIndex = dbPool.state.queries.findIndex(
      (q) => q.text === "SAVEPOINT agent_log_close",
    );
    assert.ok(jobUpdateIndex >= 0);
    assert.ok(savepointIndex > jobUpdateIndex);
    assert.ok(
      dbPool.state.queries.some((q) => q.text.includes("UPDATE certops_agent_log_stream")),
    );
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("retains a stable drift code for a failed material verification", async () => {
    let persisted;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({
        payload: { materialDeployment: { groupId: "group", rolloutId: "rollout" } },
      })] };
      if (sql.includes("UPDATE certops_consumer_deployments") || sql.includes("INSERT INTO certops_outbox")) return { rows: [] };
      if (sql.includes("UPDATE certificate_jobs")) {
        persisted = params;
        return { rows: [{ id: 42, status: "failed", error_code: params[2], completed_at: new Date() }] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    const result = await ingestResult({ dbPool, agent: agentFixture(),
      body: resultBody({ errorMessage: "material_drift_detected" }),
      deps: { consumeNonce: async () => ({ consumed: true }) } });
    assert.equal(result.errorCode, "CERTOPS_MATERIAL_DRIFT_DETECTED");
    assert.equal(persisted[2], "CERTOPS_MATERIAL_DRIFT_DETECTED");
  });

  it("clears error fields on success", async () => {
    let updateParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ status: "running" })] };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        updateParams = params;
        return {
          rows: [
            {
              id: 42,
              status: "succeeded",
              error_code: null,
              completed_at: new Date(),
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await ingestResult({
      dbPool,
      agent: agentFixture(),
      body: resultBody({ status: "succeeded", errorMessage: undefined }),
      deps: { consumeNonce: async () => ({ consumed: true }) },
    });
    assert.equal(result.status, "succeeded");
    assert.equal(result.errorCode, null);
    assert.equal(updateParams[2], null);
    assert.equal(updateParams[3], null);
    assert.equal(updateParams[7], false, "generic success must retain reconciliation fences");
  });

  it("clears an uncertain publication fence only after accepting its current claim receipt", async (t) => {
    const material = require("../../apps/api/services/certops/materialDistribution");
    let accepted = false;
    t.mock.method(material, "acceptPublicationReceipt", async ({ job }) => {
      assert.equal(job.claim_id, "claim-uuid-1");
      accepted = true;
    });
    let updateParams;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({
        payload: { publication: { materialVersionId: "version-1" } },
        needs_operator_reconciliation: true,
      })] };
      if (sql.includes("UPDATE certificate_jobs")) {
        assert.equal(accepted, true, "receipt validation must precede fence clearing");
        updateParams = params;
        return { rows: [{ id: 42, status: "succeeded", completed_at: new Date(),
          needs_operator_reconciliation: false, reconciliation_reason: null }] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await ingestResult({ dbPool, agent: agentFixture(),
      body: resultBody({ status: "succeeded", errorMessage: undefined }),
      deps: { consumeNonce: async () => ({ consumed: true }) } });
    assert.equal(updateParams[7], true);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("retains publication reconciliation when receipt validation fails", async (t) => {
    const material = require("../../apps/api/services/certops/materialDistribution");
    t.mock.method(material, "acceptPublicationReceipt", async () => {
      throw new Error("receipt mismatch");
    });
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({
        payload: { publication: { materialVersionId: "version-1" } },
        needs_operator_reconciliation: true,
      })] };
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(ingestResult({ dbPool, agent: agentFixture(),
      body: resultBody({ status: "succeeded", errorMessage: undefined }),
      deps: { consumeNonce: async () => ({ consumed: true }) } }), /receipt mismatch/);
    assert.equal(dbPool.state.queries.some(q => q.text.includes("UPDATE certificate_jobs")), false);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  for (const historicalOnly of [false, true]) {
    it(`${historicalOnly ? "retains" : "clears"} deployment reconciliation after ${historicalOnly ? "historical" : "current"} receipt validation`, async (t) => {
      const material = require("../../apps/api/services/certops/materialDistribution");
      let accepted = false;
      t.mock.method(material, "acceptDeploymentReceipt", async ({ job }) => {
        assert.equal(job.claim_id, "claim-uuid-1");
        accepted = true;
        return { historicalOnly, stage: "trust_validated" };
      });
      let updateParams;
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({
          operation: "deploy-from-store",
          payload: { materialDeployment: { materialVersionId: "version-1" } },
          needs_operator_reconciliation: true,
        })] };
        if (sql.includes("UPDATE certificate_jobs")) {
          assert.equal(accepted, true, "receipt validation must precede fence clearing");
          updateParams = params;
          return { rows: [{ id: 42, status: "succeeded", completed_at: new Date() }] };
        }
        throw new Error(`unexpected query: ${sql}`);
      });
      await ingestResult({ dbPool, agent: agentFixture(),
        body: resultBody({ status: "succeeded", errorMessage: undefined, deploymentReceipt: {} }),
        deps: { consumeNonce: async () => ({ consumed: true }) } });
      assert.equal(updateParams[7], !historicalOnly);
      assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
    });
  }

  it("retains deployment reconciliation when receipt validation fails", async (t) => {
    const material = require("../../apps/api/services/certops/materialDistribution");
    t.mock.method(material, "acceptDeploymentReceipt", async () => {
      throw new Error("deployment receipt mismatch");
    });
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({
        operation: "deploy-from-store",
        payload: { materialDeployment: { materialVersionId: "version-1" } },
        needs_operator_reconciliation: true,
      })] };
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(ingestResult({ dbPool, agent: agentFixture(),
      body: resultBody({ status: "succeeded", errorMessage: undefined, deploymentReceipt: {} }),
      deps: { consumeNonce: async () => ({ consumed: true }) } }), /deployment receipt mismatch/);
    assert.equal(dbPool.state.queries.some(q => q.text.includes("UPDATE certificate_jobs")), false);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("persists a destination receipt from the exact authenticated claim, then checks terminal replay", async () => {
    const { persistSignedDestinationDispatch } = require("../../apps/api/services/certops/deploymentDestinations");
    const { hashDeploymentDestinationValidation } = require("../../packages/contracts/certops/deployment-destination.cjs");
    const agent = agentFixture({ id: "agent-row-1", agentId: "agent-wire-42" });
    const deploymentDestination = {
      version: 1, zoneRef: "zone-1", destinationKind: "test-appliance", destinationRef: "portal-1",
      materialRef: "certificate-local", materialRevision: "revision-2", fingerprintSha256: "a".repeat(64),
    };
    const validation = {
      configurationSha256: "b".repeat(64), trustSha256: "c".repeat(64), observedStateSha256: "d".repeat(64),
      planSha256: "e".repeat(64), affectedServiceRefs: ["admin-portal"], permittedEffects: ["replace-cert"],
      mutationDomainSha256: "f".repeat(64),
    };
    const signed = {
      jobId: "42", claimId: "claim-uuid-1", workspaceId: agent.workspaceId, agentId: agent.agentId,
      action: "validate-deployment-destination", deploymentDestination,
    };
    const nonce = "current-claim-nonce-0001";
    let dispatch;
    await persistSignedDestinationDispatch({ signedJob: signed, nonce, client: { async query(sql, params) {
      assert.match(sql, /claim_id = \$3/);
      assert.equal(params[2], signed.claimId);
      dispatch = JSON.parse(params[3]);
      return { rows: [{ id: signed.jobId }] };
    } } });
    const makeReceipt = (evidence, identity = signed) => ({
      version: 1, validation: evidence, bindingSha256: hashDeploymentDestinationValidation(identity, evidence),
    });
    const receipt = makeReceipt(validation);
    let row = lockedJobRow({
      operation: signed.action, source: "api", mode: "real", lease_live: true,
      assigned_agent_id: agent.id, required_target_selector: deploymentDestination.destinationRef,
      payload: { deploymentDestination }, result_metadata: { deploymentDestinationDispatch: dispatch },
    });
    let consumes = 0;
    let policyChecks = 0;
    let currentDomain = validation.mutationDomainSha256;
    let expiresDuringCommit = false;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) return { rows: [row] };
      if (sql.includes("UPDATE certificate_jobs")) {
        assert.match(sql, /WHERE id = \$1 AND lease_expires_at > clock_timestamp\(\)/);
        if (expiresDuringCommit) return { rows: [] };
        row = { ...row, status: params[1], completed_at: new Date(), result_metadata: JSON.parse(params[6]) };
        return { rows: [row] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    const report = (overrides = {}) => ingestResult({
      dbPool, agent, body: resultBody({
        nonce, status: "succeeded", errorMessage: null, deploymentDestinationValidation: receipt, ...overrides,
      }),
      deps: {
        deploymentDestinationPolicy: { authorize({ phase, workspaceId, agentRowId, scope }) {
          policyChecks += 1;
          assert.equal(phase, "result");
          assert.equal(workspaceId, agent.workspaceId);
          assert.equal(agentRowId, agent.id);
          assert.deepEqual(scope, deploymentDestination);
          return true;
        }, resolveMutationDomain: () => currentDomain },
        consumeNonce() {
          consumes += 1;
          return row.status === "succeeded" ? { consumed: false, code: "CERTOPS_NONCE_REPLAYED" } : { consumed: true };
        },
      },
    });
    const invalid = { code: "CERTOPS_DESTINATION_VALIDATION_RECEIPT_INVALID" };
    await assert.rejects(report({ nonce: "prior-claim-for-same-agent" }), invalid);
    await assert.rejects(report({ deploymentDestinationValidation: makeReceipt(validation, { ...signed, agentId: agent.id }) }), invalid);
    await assert.rejects(report({ deploymentDestinationValidation: null }), invalid);
    await assert.rejects(report({ preflightResult: {} }), invalid);
    row.lease_live = false;
    await assert.rejects(report(), invalid);
    assert.equal(consumes, 0);
    assert.equal(policyChecks, 0);
    row.lease_live = true;
    currentDomain = "5".repeat(64);
    await assert.rejects(report(), invalid);
    assert.equal(consumes, 0);
    currentDomain = validation.mutationDomainSha256;
    expiresDuringCommit = true;
    await assert.rejects(report(), { code: CERTOPS_AGENT_LEASE_INVALID });
    assert.equal(dbPool.state.transaction.at(-1), "ROLLBACK");
    assert.equal(row.result_metadata.deploymentDestinationValidation, undefined);
    expiresDuringCommit = false;
    assert.equal((await report()).status, "succeeded");
    assert.deepEqual(row.result_metadata.deploymentDestinationValidation, {
      version: 1, agentId: agent.agentId, claimId: signed.claimId, receipt,
    });
    assert.equal(row.result_metadata.deploymentDestinationDispatch.bindingSha256, dispatch.bindingSha256);
    assert.equal(JSON.stringify(row.result_metadata).includes(nonce), false);
    currentDomain = null;
    assert.equal((await report()).duplicate, true);
    await assert.rejects(report({ deploymentDestinationValidation: makeReceipt({ ...validation, planSha256: "f".repeat(64) }) }), invalid);
    assert.equal(consumes, 3);
    assert.equal(policyChecks, 3);
  });

  it("requires a composed verifier to commit a claim-bound destination write result", async () => {
    const { EXECUTE, INVALID_RECEIPT, UNAVAILABLE, persistSignedDestinationDispatch } =
      require("../../apps/api/services/certops/deploymentDestinations");
    const {
      bindDeploymentDestinationExecutionReceipt, createDeploymentDestinationExecutionIntent,
      createDeploymentDestinationOperation, hashDeploymentDestinationValidation,
    } = require("../../packages/contracts/certops/deployment-destination.cjs");
    const { preflightDeploymentDestinationExecution, registerDeploymentDestinations } =
      require("../../packages/agent/src/deployment-destinations");
    const agent = agentFixture({
      id: "agent-row-1", agentId: "agent-wire-42", workspaceId: "00000000-0000-4000-8000-000000000001",
    });
    const deploymentDestination = {
      version: 1, zoneRef: "zone-1", destinationKind: "test-appliance", destinationRef: "portal-1",
      materialRef: "certificate-local", materialRevision: "revision-2", fingerprintSha256: "a".repeat(64),
    };
    const domain = "f".repeat(64);
    const validation = {
      configurationSha256: "b".repeat(64), trustSha256: "c".repeat(64), observedStateSha256: "d".repeat(64),
      planSha256: "e".repeat(64), affectedServiceRefs: ["admin-portal"], permittedEffects: ["replace-cert"],
      mutationDomainSha256: domain,
    };
    const validationJobId = "prior-validation";
    const validationClaimId = "prior-claim";
    const receipt = {
      version: 1, validation,
      bindingSha256: hashDeploymentDestinationValidation({
        jobId: validationJobId, claimId: validationClaimId, workspaceId: agent.workspaceId,
        agentId: agent.agentId, deploymentDestination,
      }, validation),
    };
    const issuedAt = new Date().toISOString();
    const leaseExpiresAt = new Date(Date.now() + 60_000).toISOString();
    const nonce = "execution-claim-nonce-0001";
    const job = {
      schemaVersion: 1, action: EXECUTE, jobId: "42", claimId: "claim-uuid-1", attemptId: "claim-uuid-1",
      workspaceId: agent.workspaceId, agentId: agent.agentId, mode: "real",
      issuedAt, requestedAt: issuedAt, leaseExpiresAt, expiresAt: leaseExpiresAt,
      nonce, signingKeyId: "key-1", deploymentDestination,
      deploymentDestinationExecution: { version: 1, validationJobId, validationClaimId, receipt },
      deploymentDestinationApproval: { payloadSha256: "a".repeat(64), intentSha256: "b".repeat(64) },
    };
    const preflight = await preflightDeploymentDestinationExecution({
      job, jobId: job.jobId, claimId: job.claimId, attemptId: job.attemptId,
      registry: registerDeploymentDestinations([{
        version: 1, destinationKind: deploymentDestination.destinationKind,
        validate: () => assert.fail("execution must use its own preflight"),
        authorizeExecution: () => true,
        prepareExecution: () => ({
          validation, execute: () => assert.fail("preflight must leave mutation disabled"),
        }),
      }]),
      checkLease: () => Date.parse(leaseExpiresAt), dryRun: false,
    });
    assert.deepEqual(preflight, { status: "blocked", errorMessage: "destination_execution_protection_unavailable" });

    const operation = createDeploymentDestinationOperation(job, domain);
    const owner = [agent.workspaceId, domain, operation.operationId, job.jobId, job.claimId, agent.id];
    const signedJob = { ...job, deploymentDestinationOperation: operation };
    let dispatch;
    await persistSignedDestinationDispatch({ signedJob, nonce, agentRowId: agent.id, client: { query(sql, params) {
      if (sql.includes("FROM certops_deployment_destination_operations")) {
        assert.deepEqual(params, owner);
        return { rows: [{ operation_id: operation.operationId }] };
      }
      dispatch = JSON.parse(params[3]);
      return { rows: [{ id: job.jobId }] };
    } } });
    assert.deepEqual(dispatch.operation, operation);
    const liveClaim = lockedJobRow({
      operation: EXECUTE, mode: "real", status: "running", lease_live: true, assigned_agent_id: agent.id,
      payload: { deploymentDestination, deploymentDestinationExecution: job.deploymentDestinationExecution },
      result_metadata: { deploymentDestinationDispatch: dispatch },
      approved_payload_hash: job.deploymentDestinationApproval.payloadSha256,
      approved_canonical_intent_hash: job.deploymentDestinationApproval.intentSha256,
    });
    let row = liveClaim;
    let consumes = 0;
    let writes = 0;
    let holdExists = true;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) return { rows: [row] };
      if (sql.includes("FROM certops_deployment_destination_operations")) {
        assert.match(sql, /FOR SHARE/);
        assert.deepEqual(params.map(String), owner);
        return { rows: holdExists ? [{ operation_id: operation.operationId }] : [] };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        writes += 1;
        row = { ...row, status: params[1], completed_at: new Date(), result_metadata: JSON.parse(params[6]) };
        return { rows: [row] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    const report = (result, verifyExecutionReceipt) => ingestResult({
      dbPool, agent, body: resultBody({ nonce, errorMessage: null, ...result }),
      deps: {
        deploymentDestinationPolicy: { authorize: () => true, verifyExecutionReceipt },
        consumeNonce() {
          consumes += 1;
          return row.completed_at ? { consumed: false, code: "CERTOPS_NONCE_REPLAYED" } : { consumed: true };
        },
      },
    });

    for (const status of ["succeeded", "dry_run_complete", "orphaned_unknown_effect", "awaiting_issuer"]) {
      row = liveClaim;
      await assert.rejects(report({ status }), { code: INVALID_RECEIPT });
      row = { ...liveClaim, status, completed_at: new Date(), lease_live: false };
      await assert.rejects(report({ status }), { code: INVALID_RECEIPT });
    }
    const confirmed = {
      state: "confirmed", verifiedFingerprintSha256: deploymentDestination.fingerprintSha256,
      verifiedServiceRefs: validation.affectedServiceRefs, verificationSha256: "1".repeat(64),
    };
    for (const [status, outcome] of [["succeeded", confirmed], ["orphaned_unknown_effect", { state: "unknown" }]]) {
      const executionReceipt = { version: 1, intendedEffectSha256: "2".repeat(64), outcome, bindingSha256: "3".repeat(64) };
      for (const candidate of [liveClaim, { ...liveClaim, status, completed_at: new Date(), lease_live: false },
        { ...liveClaim, operation: "renew" }]) {
        row = candidate;
        await assert.rejects(report({ status, deploymentDestinationExecutionReceipt: executionReceipt }), { code: UNAVAILABLE });
      }
    }
    row = { ...liveClaim, lease_live: false };
    await assert.rejects(report(preflight), { code: INVALID_RECEIPT });
    row = liveClaim;
    holdExists = false;
    await assert.rejects(report(preflight), { code: UNAVAILABLE });
    holdExists = true;
    assert.equal(consumes, 0);
    assert.equal(writes, 0);

    for (const outcome of [preflight, { status: "failed" }, { status: "rejected" }]) {
      row = liveClaim;
      assert.equal((await report(outcome)).status, outcome.status);
      assert.deepEqual(row.result_metadata.deploymentDestinationDispatch.operation, operation);
      assert.equal((await report(outcome)).duplicate, true);
      await assert.rejects(report({ status: "succeeded" }), { code: INVALID_RECEIPT });
      holdExists = false;
      await assert.rejects(report(outcome), { code: UNAVAILABLE });
      holdExists = true;
    }
    assert.equal(consumes, 6);
    assert.equal(writes, 3);
    assert.equal(dbPool.state.jobLogs.length, 3);

    row = liveClaim;
    const intent = createDeploymentDestinationExecutionIntent(signedJob);
    const executionReceipt = bindDeploymentDestinationExecutionReceipt(signedJob, intent, confirmed);
    assert.ok(executionReceipt);
    const result = { status: "succeeded", deploymentDestinationExecutionReceipt: executionReceipt };
    await assert.rejects(report(result, () => false), { code: INVALID_RECEIPT });
    assert.equal(consumes, 6);
    let verified = 0;
    function verifyExecutionReceipt(context) {
      verified += 1;
      assert.deepEqual(context.intent, intent);
      assert.deepEqual(context.scope, deploymentDestination);
      assert.deepEqual(context.receipt, executionReceipt);
      return true;
    }
    assert.equal((await report(result, verifyExecutionReceipt)).status, "succeeded");
    const { confirmedEvidenceSha256, ...confirmedExecution } = row.result_metadata.deploymentDestinationExecution;
    assert.match(confirmedEvidenceSha256, /^[a-f0-9]{64}$/);
    assert.deepEqual(confirmedExecution, {
      version: 1, agentId: agent.agentId, claimId: job.claimId, receipt: executionReceipt,
    });
    assert.equal((await report(result, verifyExecutionReceipt)).duplicate, true);
    assert.equal(verified, 1);
    assert.equal(consumes, 8);
    assert.equal(writes, 4);
    holdExists = false;
    await assert.rejects(report(result, verifyExecutionReceipt), { code: UNAVAILABLE });
    assert.equal(dbPool.state.queries.filter(({ text }) => /^(?:INSERT INTO|UPDATE|DELETE FROM) certops_deployment_destination_operations/.test(text.trim())).length, 0);
  });

  it("refuses deployment destination receipts on live and terminal claims before nonce replay", async () => {
    for (const status of ["running", "succeeded"]) {
      const dbPool = createMockPool((sql) => {
        if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({ status })] };
        throw new Error(`unexpected query: ${sql}`);
      });
      await assert.rejects(ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({ status: "succeeded", deploymentDestinationValidation: {} }),
        deps: { consumeNonce: async () => assert.fail("unsupported receipt reached nonce processing") },
      }), { code: "CERTOPS_DESTINATION_VALIDATION_UNAVAILABLE" });
      assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
    }
  });

  it("rejects a sequence regression after nonce consumption and rolls the whole transaction back", async () => {
    let nonceConsumed = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow()] };
      if (sql.includes("SET last_sequence")) {
        // Check ordering: auth (route), nonce replay, then sequence.
        assert.equal(nonceConsumed, true, "nonce must be checked before sequence");
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        envelope: { sequence: 4 },
        body: resultBody(),
        deps: {
          consumeNonce: async () => {
            nonceConsumed = true;
            return { consumed: true };
          },
        },
      }),
      (error) => error.code === CERTOPS_AGENT_SEQUENCE_REGRESSION,
    );
    // Rollback also un-consumes the nonce ledger write for this message.
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "ROLLBACK"]);
  });

  it("accepts an increasing sequence and completes result ingestion", async () => {
    let casParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow()] };
      if (sql.includes("SET last_sequence")) {
        casParams = params;
        return { rows: [{ id: "agent-row-1" }] };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        return {
          rows: [
            {
              id: 42,
              status: "failed",
              error_code: params[2],
              completed_at: new Date(),
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    const result = await ingestResult({
      dbPool,
      agent: agentFixture(),
      envelope: { sequence: 11 },
      body: resultBody(),
      deps: { consumeNonce: async () => ({ consumed: true }) },
    });
    assert.equal(result.status, "failed");
    assert.deepEqual(casParams, ["agent-row-1", 11]);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("maps orphaned_unknown_effect and persists reconciliation fields from errorMessage", async () => {
    let updateParams = null;
    let updateSql = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ status: "running", mode: "real" })] };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        updateSql = sql;
        updateParams = params;
        return {
          rows: [
            {
              id: 42,
              status: "orphaned_unknown_effect",
              error_code: params[2],
              completed_at: new Date("2026-07-22T10:20:00.000Z"),
              needs_operator_reconciliation: true,
              reconciliation_reason: params[5],
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await ingestResult({
      dbPool,
      agent: agentFixture(),
      body: resultBody({
        status: "orphaned_unknown_effect",
        errorMessage:
          "target 2 failed (multi-target rollback uncertain: target 1 rollback failed; " +
          "needsOperatorReconciliation=true; reconciliationReason=multi_target_rollback_uncertain)",
      }),
      deps: { consumeNonce: async () => ({ consumed: true }) },
    });

    assert.equal(result.status, "orphaned_unknown_effect");
    assert.equal(updateParams[1], "orphaned_unknown_effect");
    assert.equal(updateParams[4], true);
    assert.equal(updateParams[5], "multi_target_rollback_uncertain");
    assert.match(updateSql, /needs_operator_reconciliation/);
    assert.match(updateSql, /reconciliation_reason/);
  });

  it("sets fallback reconciliation_reason when orphaned markers are missing", async () => {
    let updateParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ status: "running", mode: "real" })] };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        updateParams = params;
        return {
          rows: [
            {
              id: 42,
              status: "orphaned_unknown_effect",
              error_code: params[2],
              completed_at: new Date(),
              needs_operator_reconciliation: true,
              reconciliation_reason: params[5],
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    await ingestResult({
      dbPool,
      agent: agentFixture(),
      body: resultBody({
        status: "orphaned_unknown_effect",
        errorMessage: "first-ever deploy may be live; operator reconciliation is required",
      }),
      deps: { consumeNonce: async () => ({ consumed: true }) },
    });

    assert.equal(updateParams[4], true);
    assert.equal(
      updateParams[5],
      dispatchTest.FALLBACK_ORPHANED_RECONCILIATION_REASON,
    );
  });

  it("does not set needs_operator_reconciliation for dry_run_complete", async () => {
    let updateParams = null;
    const dbPool = createMockPool((sql, params) => {
      if (sql.includes("FOR UPDATE")) {
        return {
          rows: [lockedJobRow({ status: "running", mode: "dry_run" })],
        };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        updateParams = params;
        return {
          rows: [
            {
              id: 42,
              status: "dry_run_complete",
              error_code: null,
              completed_at: new Date(),
              needs_operator_reconciliation: false,
              reconciliation_reason: null,
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await ingestResult({
      dbPool,
      agent: agentFixture(),
      body: resultBody({
        status: "dry_run_complete",
        errorMessage: undefined,
      }),
      deps: { consumeNonce: async () => ({ consumed: true }) },
    });

    assert.equal(result.status, "dry_run_complete");
    assert.equal(updateParams[4], false);
    assert.equal(updateParams[5], null);
  });

  it("rejects dry_run jobs that report succeeded", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ mode: "dry_run" })] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({ status: "succeeded", errorMessage: undefined }),
        deps: { consumeNonce: async () => ({ consumed: true }) },
      }),
      (error) => error.code === CERTOPS_AGENT_RESULT_STATUS_INVALID,
    );
  });

  it("rejects real jobs that report dry_run_complete", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ mode: "real" })] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({
          status: "dry_run_complete",
          errorMessage: undefined,
        }),
        deps: { consumeNonce: async () => ({ consumed: true }) },
      }),
      (error) => error.code === CERTOPS_AGENT_RESULT_STATUS_INVALID,
    );
  });

  it("rejects dry_run jobs that report orphaned_unknown_effect", async () => {
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ mode: "dry_run" })] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({ status: "orphaned_unknown_effect" }),
        deps: { consumeNonce: async () => ({ consumed: true }) },
      }),
      (error) => error.code === CERTOPS_AGENT_RESULT_STATUS_INVALID,
    );
  });

  it("rejects awaiting_issuer on ordinary ACME renew jobs until enrollment binding exists", async () => {
    let nonceConsulted = false;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) {
        return { rows: [lockedJobRow({ mode: "real", operation: "renew" })] };
      }
      throw new Error(`unexpected query: ${sql}`);
    });
    await assert.rejects(
      ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({
          status: "awaiting_issuer",
          errorMessage: undefined,
          enrollmentResult: {
            enrollmentId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            attempt: 1,
            state: "pending_issuance",
            requestId: 4242,
          },
        }),
        deps: {
          consumeNonce: async () => {
            nonceConsulted = true;
            return { consumed: true };
          },
        },
      }),
      (error) =>
        error.code === CERTOPS_AGENT_RESULT_STATUS_INVALID &&
        /awaiting_issuer requires a bound enrollment/i.test(
          error.message,
        ),
    );
    assert.equal(nonceConsulted, false);
    assert.equal(
      dbPool.state.queries.some((q) => q.text.includes("UPDATE certificate_jobs")),
      false,
    );
  });

  for (const status of ["succeeded", "failed"]) {
    it(`rejects enrollmentResult on ordinary ACME ${status} results until enrollment binding exists`, async () => {
      let nonceConsulted = false;
      const dbPool = createMockPool((sql) => {
        if (sql.includes("FOR UPDATE")) {
          return { rows: [lockedJobRow({ mode: "real", operation: "renew" })] };
        }
        throw new Error(`unexpected query: ${sql}`);
      });
      await assert.rejects(
        ingestResult({
          dbPool,
          agent: agentFixture(),
          body: resultBody({
            status,
            errorMessage: status === "failed" ? "renewal timed out" : undefined,
            enrollmentResult: {
              enrollmentId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
              attempt: 1,
              state: "pending_issuance",
              requestId: 4242,
            },
          }),
          deps: {
            consumeNonce: async () => {
              nonceConsulted = true;
              return { consumed: true };
            },
          },
        }),
        (error) =>
          error.code === CERTOPS_AGENT_RESULT_STATUS_INVALID &&
          /enrollmentResult requires a bound enrollment/i.test(
            error.message,
          ),
      );
      assert.equal(nonceConsulted, false);
      assert.equal(
        dbPool.state.queries.some((q) => q.text.includes("UPDATE certificate_jobs")),
        false,
      );
    });
  }

  it("treats duplicate terminal result delivery as idempotent", async () => {
    const completedAt = new Date("2026-07-22T10:20:00.000Z");
    let updateCount = 0;
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FOR UPDATE")) {
        return {
          rows: [
            lockedJobRow({
              status: "orphaned_unknown_effect",
              mode: "real",
              error_code: "AGENT_RESULT_ORPHANED_UNKNOWN_EFFECT",
              completed_at: completedAt,
            }),
          ],
        };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        updateCount += 1;
        throw new Error("duplicate terminal results must not re-write");
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await ingestResult({
      dbPool,
      agent: agentFixture(),
      body: resultBody({ status: "orphaned_unknown_effect" }),
      deps: {
        consumeNonce: async () => ({
          consumed: false,
          code: "CERTOPS_NONCE_REPLAYED",
        }),
      },
    });

    assert.equal(result.ok, true);
    assert.equal(result.duplicate, true);
    assert.equal(result.status, "orphaned_unknown_effect");
    assert.equal(updateCount, 0);
    assert.deepEqual(dbPool.state.transaction, ["BEGIN", "COMMIT"]);
  });

  it("never changes enrollment or preflight facts on a duplicate nonce", async () => {
    const enrollments = require("../../apps/api/services/certops/certificateEnrollments");
    const mocks = require("node:test").mock;
    const enrollment = mocks.method(enrollments, "recordEnrollmentResult", async () => { throw new Error("unexpected enrollment write"); });
    const preflight = mocks.method(enrollments, "recordPreflightResult", async () => { throw new Error("unexpected preflight write"); });
    try {
      for (const variant of [
        { operation: "renew", enrollment_id: "enrollment", body: { enrollmentResult: { state: "issued" } } },
        { operation: "adcs-preflight", body: { preflightResult: { verdict: "safe" } } },
      ]) {
        const dbPool = createMockPool(sql => {
          if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({ status: "failed", completed_at: new Date(), ...variant, body: undefined })] };
          throw new Error(`unexpected query: ${sql}`);
        });
        const result = await ingestResult({ dbPool, agent: agentFixture(), body: resultBody(variant.body),
          deps: { consumeNonce: async () => ({ consumed: false, code: "CERTOPS_NONCE_REPLAYED" }) } });
        assert.equal(result.duplicate, true);
        await assert.rejects(ingestResult({ dbPool, agent: agentFixture(), body: resultBody(variant.body),
          deps: { consumeNonce: async () => ({ consumed: true }) } }), { code: CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH });
      }
      assert.equal(enrollment.mock.callCount(), 0);
      assert.equal(preflight.mock.callCount(), 0);
    } finally { enrollment.mock.restore(); preflight.mock.restore(); }
  });

  it("still acknowledges an already committed store result after its lease is cleared", async () => {
    const dbPool = createMockPool(sql => {
      if (sql.includes("FOR UPDATE")) return { rows: [lockedJobRow({ status: "succeeded", completed_at: new Date(),
        payload: { target: { type: "windows-cert-store", reference: "host.example.com", store: "My" } }, lease_live: false })] };
      throw new Error(`unexpected query: ${sql}`);
    });
    const result = await ingestResult({ dbPool, agent: agentFixture(), body: resultBody({ status: "succeeded" }),
      deps: { consumeNonce: async () => ({ consumed: false, code: "CERTOPS_NONCE_REPLAYED" }) } });
    assert.equal(result.duplicate, true);
  });

  it("parses agent reconciliation markers from errorMessage", () => {
    const parsed = dispatchTest.parseReconciliationFromErrorMessage(
      "boom (needsOperatorReconciliation=true; reconciliationReason=multi_target_rollback_uncertain)",
    );
    assert.equal(parsed.needsOperatorReconciliation, true);
    assert.equal(parsed.reconciliationReason, "multi_target_rollback_uncertain");
  });

  it("locks the agent row before the job row (matches claim/lease lock ordering, avoids AB-BA deadlock)", async () => {
    // Regression: claimJobs/renewJobLease both lock certops_agents before
    // any certificate_jobs row (via enforceAgentSequence's FOR UPDATE on
    // the agent row, ahead of the job SELECT). ingestResult used to invert
    // this by locking the job row first and the agent row only later
    // inside enforceSequence, which could deadlock against a concurrent
    // claim/lease-renew for the same agent. Assert the query order here so
    // a future refactor cannot silently reintroduce the inversion.
    const queryOrder = [];
    const dbPool = createMockPool((sql) => {
      if (sql.includes("FROM certops_agents") && sql.includes("FOR UPDATE")) {
        queryOrder.push("agent-lock");
        return { rows: [{ id: "agent-row-1" }] };
      }
      if (sql.includes("FROM certificate_jobs") && sql.includes("FOR UPDATE")) {
        queryOrder.push("job-lock");
        return { rows: [lockedJobRow({ status: "running", mode: "real" })] };
      }
      if (sql.includes("UPDATE certificate_jobs")) {
        return {
          rows: [
            {
              id: 42,
              status: "succeeded",
              error_code: null,
              completed_at: new Date("2026-07-22T10:20:00.000Z"),
            },
          ],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    });

    const result = await ingestResultImpl({
      dbPool,
      agent: agentFixture(),
      body: resultBody({ status: "succeeded", errorMessage: undefined }),
      deps: {
        consumeNonce: async () => ({ consumed: true }),
        enforceAgentSequence: async () => {},
      },
    });

    assert.equal(result.status, "succeeded");
    assert.deepEqual(dbPool.state.lockOrder.slice(0, 2), ["agent-lock", "job-lock"]);
  });

  describe("result_metadata / certificate_job_log population (Bug 2: every real agent result used to leave both at their insert-time defaults)", () => {
    it("preserves server-owned preflight version context across agent result ingestion", async () => {
      const context={issuerVersion:2,caKeySha256:"ab".repeat(32),confirmedAt:"2026-11-16T10:00:00Z"};
      let metadata;
      const dbPool=createMockPool((sql,params)=>{
        if(sql.includes("FOR UPDATE")) return {rows:[lockedJobRow({status:"running",mode:"real",operation:"adcs-preflight",result_metadata:{preflightContext:context}})]};
        if(sql.includes("UPDATE certificate_jobs")) {
          metadata=JSON.parse(params[6]);return {rows:[{id:42,status:"failed",error_code:params[2],completed_at:new Date()}]};
        }
        throw new Error(`unexpected query: ${sql}`);
      });
      await ingestResult({dbPool,agent:agentFixture(),body:resultBody({status:"failed",errorMessage:"CA temporarily unavailable"}),
        deps:{consumeNonce:async()=>({consumed:true})}});
      assert.deepEqual(metadata.preflightContext,context);
    });
    it("populates result_metadata from the generic resultBody fields and writes a certificate_job_log row on failure", async () => {
      let updateParams = null;
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("FOR UPDATE")) {
          return {
            rows: [lockedJobRow({ status: "running", mode: "real", operation: "deploy" })],
          };
        }
        if (sql.includes("UPDATE certificate_jobs")) {
          updateParams = params;
          return {
            rows: [
              {
                id: 42,
                status: "failed",
                error_code: params[2],
                completed_at: new Date("2026-07-22T10:20:00.000Z"),
                needs_operator_reconciliation: false,
                reconciliation_reason: null,
              },
            ],
          };
        }
        throw new Error(`unexpected query: ${sql}`);
      });

      const result = await ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({
          status: "failed",
          errorMessage: "deploy step failed",
          rejectionReason: "TARGET_UNREACHABLE",
          keyRotated: false,
        }),
        deps: { consumeNonce: async () => ({ consumed: true }) },
      });

      assert.equal(result.status, "failed");
      // $7 is result_metadata in the UPDATE certificate_jobs SET list above.
      const persistedMetadata = JSON.parse(updateParams[6]);
      assert.equal(persistedMetadata.rejectionReason, "TARGET_UNREACHABLE");
      assert.equal(persistedMetadata.keyRotated, false);
      // No trustResult on a deploy job: no trust-anchor fields invented.
      assert.equal("outcome" in persistedMetadata, false);

      assert.equal(dbPool.state.jobLogs.length, 1);
      const [jobLog] = dbPool.state.jobLogs;
      assert.equal(jobLog.workspaceId, WORKSPACE_A);
      assert.equal(jobLog.jobId, 42);
      assert.equal(jobLog.eventType, "job.failed");
      assert.equal(jobLog.status, "failed");
      assert.match(jobLog.message, /deploy step failed/);
      assert.equal(jobLog.metadata.agentId, "agent-01");
      assert.equal(jobLog.metadata.errorCode, "TARGET_UNREACHABLE");
      assert.equal(jobLog.metadata.rejectionReason, "TARGET_UNREACHABLE");
      assert.equal(jobLog.metadata.keyRotated, false);
    });

    it("populates result_metadata with trust-result fields and writes a certificate_job_log row for a failed distribute-trust result", async () => {
      // A terminal-negative status is used here (rather than "succeeded") so
      // this test does not depend on ingestTrustJobResult, which is not an
      // injectable dependency of ingestResult; result_metadata/job_log
      // population happens from body.trustResult before that branch runs,
      // so it applies identically regardless of the terminal outcome.
      let updateParams = null;
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("FROM certops_agents") && sql.includes("FOR UPDATE")) {
          return { rows: [{ id: "agent-row-1" }] };
        }
        if (sql.includes("FROM certificate_jobs") && sql.includes("FOR UPDATE")) {
          return {
            rows: [
              lockedJobRow({
                status: "running",
                mode: "real",
                operation: "distribute-trust",
              }),
            ],
          };
        }
        if (sql.includes("UPDATE certificate_jobs")) {
          updateParams = params;
          return {
            rows: [
              {
                id: 42,
                status: "failed",
                error_code: params[2],
                completed_at: new Date("2026-07-22T10:20:00.000Z"),
                needs_operator_reconciliation: false,
                reconciliation_reason: null,
              },
            ],
          };
        }
        if (
          sql.includes("FROM certops_trust_anchor_installations") &&
          sql.includes("FOR UPDATE")
        ) {
          // unwindTerminalTrustJob's own lock query, reached via
          // onTrustJobTerminalTransition for the terminal-negative status
          // used here; no installation row for this test's synthetic job.
          return { rows: [] };
        }
        if (
          sql.includes("SELECT provenance") &&
          sql.includes("certops_trust_anchor_installations")
        ) {
          return { rows: [{ provenance: "api" }] };
        }
        throw new Error(`unexpected query: ${sql}`);
      });

      const trustResult = {
        outcome: "install_failed",
        mutationAttempted: true,
        mutationPerformed: false,
        failureCategory: "permission_denied",
        observedFingerprintBefore: null,
        observedFingerprintAfter: null,
        store: "root",
        transitionGeneration: 3,
      };

      const result = await ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({
          status: "failed",
          errorMessage: "agent could not write to the trust store",
          trustResult,
        }),
        deps: {
          consumeNonce: async () => ({ consumed: true }),
          enforceAgentSequence: async () => {},
        },
      });

      assert.equal(result.status, "failed");
      const persistedMetadata = JSON.parse(updateParams[6]);
      assert.equal(persistedMetadata.outcome, "install_failed");
      assert.equal(persistedMetadata.mutationPerformed, false);
      assert.equal(persistedMetadata.failureCategory, "permission_denied");
      assert.equal(persistedMetadata.store, "root");
      assert.equal(persistedMetadata.transitionGeneration, 3);

      assert.equal(dbPool.state.jobLogs.length, 1);
      const [jobLog] = dbPool.state.jobLogs;
      assert.equal(jobLog.eventType, "job.failed");
      assert.equal(jobLog.status, "failed");
      assert.equal(jobLog.metadata.outcome, "install_failed");
      assert.equal(jobLog.metadata.failureCategory, "permission_denied");
    });
  });

  describe("CERTOPS_JOB_FAILED audit symmetry with the success path (Bug 3)", () => {
    it("includes the same trust-result fields the success-path audit already carries, plus provenance read from the installation row", async () => {
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("FROM certops_agents") && sql.includes("FOR UPDATE")) {
          return { rows: [{ id: "agent-row-1" }] };
        }
        if (sql.includes("FROM certificate_jobs") && sql.includes("FOR UPDATE")) {
          return {
            rows: [
              lockedJobRow({
                status: "running",
                mode: "real",
                operation: "distribute-trust",
              }),
            ],
          };
        }
        if (sql.includes("UPDATE certificate_jobs")) {
          return {
            rows: [
              {
                id: 42,
                status: "failed",
                error_code: params[2],
                completed_at: new Date("2026-07-22T10:20:00.000Z"),
                needs_operator_reconciliation: false,
                reconciliation_reason: null,
              },
            ],
          };
        }
        if (
          sql.includes("FROM certops_trust_anchor_installations") &&
          sql.includes("FOR UPDATE")
        ) {
          return { rows: [] };
        }
        if (
          sql.includes("SELECT provenance") &&
          sql.includes("certops_trust_anchor_installations")
        ) {
          return { rows: [{ provenance: "system" }] };
        }
        throw new Error(`unexpected query: ${sql}`);
      });

      const trustResult = {
        outcome: "install_failed",
        mutationAttempted: true,
        mutationPerformed: false,
        failureCategory: "permission_denied",
        observedFingerprintBefore: "11:22:33",
        observedFingerprintAfter: null,
      };

      await ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({
          status: "failed",
          errorMessage: "agent could not write to the trust store",
          trustResult,
        }),
        deps: {
          consumeNonce: async () => ({ consumed: true }),
          enforceAgentSequence: async () => {},
        },
      });

      assert.equal(dbPool.state.audits.length, 1);
      const [audit] = dbPool.state.audits;
      assert.equal(audit.action, "CERTOPS_JOB_FAILED");
      // Same fields the success-path CERTOPS_TRUST_ANCHOR_DISTRIBUTED/REVOKED
      // audit above already carries, so the two paths are symmetric.
      assert.equal(audit.metadata.outcome, "install_failed");
      assert.equal(audit.metadata.mutationPerformed, false);
      assert.equal(audit.metadata.failureCategory, "permission_denied");
      assert.equal(audit.metadata.observedFingerprintBefore, "11:22:33");
      assert.equal(audit.metadata.observedFingerprintAfter, null);
      assert.equal(audit.metadata.provenance, "system");
    });

    it("falls back to null (never invents a value) for trust-result fields a non-trust-anchor job's body never reports", async () => {
      const dbPool = createMockPool((sql, params) => {
        if (sql.includes("FOR UPDATE")) {
          return {
            rows: [lockedJobRow({ status: "running", mode: "real", operation: "deploy" })],
          };
        }
        if (sql.includes("UPDATE certificate_jobs")) {
          return {
            rows: [
              {
                id: 42,
                status: "failed",
                error_code: params[2],
                completed_at: new Date(),
                needs_operator_reconciliation: false,
                reconciliation_reason: null,
              },
            ],
          };
        }
        throw new Error(`unexpected query: ${sql}`);
      });

      await ingestResult({
        dbPool,
        agent: agentFixture(),
        body: resultBody({ status: "failed", errorMessage: "deploy step failed" }),
        deps: { consumeNonce: async () => ({ consumed: true }) },
      });

      assert.equal(dbPool.state.audits.length, 1);
      const [audit] = dbPool.state.audits;
      assert.equal(audit.action, "CERTOPS_JOB_FAILED");
      // deploy is not a trust-anchor operation: no trustResultAuditFields at
      // all should be merged in, matching pre-fix behavior for non-trust jobs.
      assert.equal("outcome" in audit.metadata, false);
      assert.equal("provenance" in audit.metadata, false);
    });
  });
});
