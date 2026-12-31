const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  summarizeAgents,
  loadCertopsReality,
  loadAdcsReality,
  loadAcmeStoreIssuance,
  loadControllerReality,
  loadDistributionReality,
  loadOutboxBacklog,
  loadOverdueEnrollments,
  loadSessionCertificates,
  loadJobStatus,
} = require("../../apps/api/services/onboarding/certopsReality");

const agent = (over = {}) => ({
  id: "row-1",
  agentId: "wire-1",
  name: "web-01",
  hostname: "web-01",
  platform: "linux",
  status: "active",
  agentKind: "normal",
  livenessState: "live",
  createdAt: "2026-10-19T10:00:00.000Z",
  supportedOperations: [],
  declaredCapabilities: [],
  ...over,
});

describe("summarizeAgents", () => {
  it("ignores retired and diagnostic agents", () => {
    const summary = summarizeAgents([
      agent(),
      agent({ id: "r", status: "retired" }),
      agent({ id: "d", agentKind: "diagnostic" }),
    ]);
    assert.equal(summary.total, 1);
    assert.equal(summary.live, 1);
  });

  it("counts only live agents and never claims execution from a stale one", () => {
    const summary = summarizeAgents([
      agent({ livenessState: "stale", supportedOperations: ["issue"] }),
    ]);
    assert.equal(summary.total, 1);
    assert.equal(summary.live, 0);
    assert.equal(summary.executionEnabled, false);
  });

  it("detects execution only from executable operations", () => {
    assert.equal(
      summarizeAgents([agent({ supportedOperations: ["noop"] })]).executionEnabled,
      false,
    );
    assert.equal(
      summarizeAgents([agent({ supportedOperations: ["noop", "renew"] })])
        .executionEnabled,
      true,
    );
  });

  it("flags agents registered since the wizard started", () => {
    const summary = summarizeAgents(
      [
        agent({ id: "a", createdAt: "2026-10-19T09:00:00.000Z" }),
        agent({ id: "b", createdAt: "2026-10-19T11:00:00.000Z" }),
      ],
      { since: "2026-10-19T10:00:00.000Z" },
    );
    assert.equal(summary.registeredSinceToken, 1);
  });

  it("marks agents that existed before the session so the guide can offer reuse", () => {
    const { items } = summarizeAgents(
      [
        agent({ id: "old", createdAt: "2026-10-19T09:00:00.000Z" }),
        agent({ id: "new", createdAt: "2026-10-19T11:00:00.000Z" }),
      ],
      { since: "2026-10-19T10:00:00.000Z" },
    );
    assert.equal(items.find((i) => i.id === "old").existedBeforeSession, true);
    assert.equal(items.find((i) => i.id === "new").existedBeforeSession, false);
    assert.equal(
      items.find((i) => i.id === "old").createdAt,
      "2026-10-19T09:00:00.000Z",
    );
  });

  it("never claims an agent pre-dates a session it cannot date", () => {
    const [item] = summarizeAgents([
      agent({ createdAt: "2026-10-19T09:00:00.000Z" }),
    ]).items;
    assert.equal(item.existedBeforeSession, false);
  });

  it("reports platform and capabilities per agent so a pick can be scoped", () => {
    const { items } = summarizeAgents([
      agent({
        id: "win",
        platform: "win32",
        declaredCapabilities: ["windows-cert-store-v1", "adcs-enroll-v1"],
      }),
      agent({ id: "lin", platform: "linux" }),
    ]);
    const win = items.find((i) => i.id === "win");
    assert.equal(win.platform, "win32");
    assert.deepEqual(win.declaredCapabilities, [
      "windows-cert-store-v1",
      "adcs-enroll-v1",
    ]);
    assert.equal(items.find((i) => i.id === "lin").platform, "linux");
    assert.deepEqual(items.find((i) => i.id === "lin").declaredCapabilities, []);
  });

  it("exposes only safe fields", () => {
    const [item] = summarizeAgents([
      agent({ pinnedSigningKeyId: "secret-ish", credential: "x" }),
    ]).items;
    assert.equal(item.pinnedSigningKeyId, undefined);
    assert.equal(item.credential, undefined);
    assert.equal(item.hostname, "web-01");
  });
});

describe("loadAcmeStoreIssuance", () => {
  const workspaceId = "aa97a089-82b7-40f6-b962-26f3d209760b";
  const agentId = "ae43252e-da0f-43b2-b35d-f226efc2f03a";
  const job = {
    id: "c93bd869-a00d-413d-aa67-a8f90db4d69a",
    operation: "issue",
    mode: "real",
    targetType: "windows-cert-store",
    agentId,
  };
  const since = "2026-12-10T06:00:00.000Z";

  it("does not adopt other destinations, agents or dry runs", async () => {
    const pool = { query: () => assert.fail("unrelated jobs must not query enrollment") };
    for (const changes of [
      { targetType: "windows-iis" },
      { agentId: "another-agent" },
      { mode: "dry_run" },
      { operation: "renew" },
    ]) {
      assert.equal(await loadAcmeStoreIssuance(pool, workspaceId, {
        job: { ...job, ...changes }, agentId, since,
      }), null);
    }
  });

  it("requires verified installation evidence tied to the successful current job", async () => {
    for (const [state, currentJobStatus, materialMatches, installed] of [
      ["installing", "running", true, false],
      ["installed", "running", true, false],
      ["installed", "succeeded", false, false],
      ["installed", "succeeded", true, true],
    ]) {
      const pool = {
        query: async (sql, params) => {
          assert.deepEqual(params, [workspaceId, job.id, agentId, since]);
          assert.match(sql, /e\.original_job_id=\$2::uuid/);
          assert.match(sql, /current_job\.assigned_agent_id=e\.agent_id/);
          return { rows: [{
            id: "enrollment-1", state, agent_id: agentId, certificate_id: "certificate-1",
            current_job_id: "continuation-1", current_job_status: currentJobStatus,
            material_matches: materialMatches,
          }] };
        },
      };
      const facts = await loadAcmeStoreIssuance(pool, workspaceId, { job, agentId, since });
      assert.deepEqual(facts, {
        jobId: job.id, currentJobId: "continuation-1", agentId,
        enrollmentId: "enrollment-1", certificateId: "certificate-1",
        enrollmentState: state, installed,
        outcomeUncertain: false, recoveryAvailable: false,
      });
    }
  });
});

describe("loadAdcsReality", () => {
  it("reports scoped store issuance separately from verified installation and service", async () => {
    const jobId = "11111111-1111-4111-8111-111111111111";
    const agentId = "22222222-2222-4222-8222-222222222222";
    const issuerId = "33333333-3333-4333-8333-333333333333";
    const since = "2026-11-01T00:00:00Z";
    const base = { job_id: jobId, agent_id: agentId, issuer_id: issuerId, enrollment_id: "e", certificate_id: "c", job_status: "succeeded" };
    for (const [state, status, fingerprint, installed] of [["requested", "provisioning", null, false], ["installed", "provisioning", "ab", false], ["installed", "active", "ab", true]]) {
      const answers = [{ rows: [] }, { rows: [{ n: 0 }] }, { rows: [{ installed: 0 }] }, { rows: [] },
        { rows: [{ ...base, enrollment_state: state, certificate_status: status, fingerprint_sha256: fingerprint }] }];
      let query;
      const pool = { query: async (sql, params) => { if (sql.includes("j.operation='issue'")) query = { sql, params }; return answers.shift(); } };
      const result = await loadAdcsReality(pool, "workspace", { issueJobId: jobId, agentId, issuerId, since });
      assert.equal(result.storeIssuance.requested, true);
      assert.equal(result.storeIssuance.installed, installed);
      assert.equal(result.storeIssuance.served, null);
      assert.deepEqual(query.params, ["workspace", jobId, agentId, issuerId, since]);
      assert.match(query.sql, /j\.assigned_agent_id=e\.agent_id/);
    }
  });

  it("says that nothing was sent to the CA only when that is certain", async () => {
    const jobId = "11111111-1111-4111-8111-111111111111";
    const other = "44444444-4444-4444-8444-444444444444";
    const dryRun = 'refusing mode:"real" job because local execution.dryRun is true; set execution.dryRun to false to perform real side effects, or ask the control plane for a mode:"dry_run" job';
    const refused = { job_status: "rejected", error_code: "CERTOPS_APPROVAL_REJECTED", claimed_by_agent_id: null, attempt_count: 0 };
    const blocked = { job_status: "blocked", error_code: "AGENT_RESULT_BLOCKED", error_message: dryRun, claimed_by_agent_id: other, attempt_count: 1 };
    const cases = [
      [refused, true],
      [blocked, true],
      [{ ...refused, claimed_by_agent_id: other }, false],
      // A requeue clears the agent, so the count is what proves no claim.
      [{ ...refused, attempt_count: 1 }, false],
      [{ ...refused, error_code: "issuer_not_allowlisted" }, false],
      [{ ...blocked, mode: "dry_run" }, false],
      // The agent also answers "blocked" when it loses its lease half way.
      [{ ...blocked, error_message: "lease renew aborted: lease expired" }, false],
      [{ ...blocked, enrollment_state: "submission_uncertain" }, false],
      [{ ...blocked, request_id: 42 }, false],
      [{ ...blocked, operator_request_id: "42" }, false],
      [{ ...blocked, current_job_id: other }, false],
      [{ ...blocked, needs_operator_reconciliation: true }, false],
      [{ job_status: "failed", error_code: "AGENT_RESULT_FAILED" }, false],
      [{ job_status: "running" }, false],
    ];
    for (const [facts, expected] of cases) {
      const row = { job_id: jobId, agent_id: jobId, issuer_id: jobId, enrollment_id: "e", certificate_id: "c",
        enrollment_state: "requested", certificate_status: "provisioning", fingerprint_sha256: null,
        mode: "real", attempt_count: 1, current_job_id: jobId, request_id: null, operator_request_id: null, needs_operator_reconciliation: false, ...facts };
      const answers = [{ rows: [] }, { rows: [{ n: 0 }] }, { rows: [{ installed: 0 }] }, { rows: [] }, { rows: [row] }];
      const result = await loadAdcsReality({ query: async () => answers.shift() }, "workspace", { issueJobId: jobId, agentId: jobId, issuerId: jobId });
      assert.equal(result.storeIssuance.neverSubmitted, expected, JSON.stringify(facts));
    }
  });

  it("says when a store request needs an operator to move on", async () => {
    const jobId = "11111111-1111-4111-8111-111111111111";
    const later = new Date(Date.now() + 900000);
    // [enrollment state, latest job, next attempt, needs an operator]
    const cases = [
      ["requested", "pending_approval", null, false],
      ["submitting", "running", null, false],
      ["submitting", "failed", later, false],
      ["pending_issuance", "awaiting_issuer", later, false],
      ["installing", "orphaned_unknown_effect", null, true],
      // The scheduler never replaces a lost job, whatever date is still planned.
      ["installing", "orphaned_unknown_effect", later, true],
      ["submission_uncertain", "orphaned_unknown_effect", later, true],
      ["cancelled", "orphaned_unknown_effect", later, false],
      ["requested", "failed", null, true],
      ["requested", "blocked", null, true],
      ["install_failed", "failed", null, true],
      ["submission_uncertain", "failed", null, true],
      ["installed", "succeeded", null, false],
      ["denied", "failed", null, false],
      ["cancelled", "failed", null, false],
    ];
    for (const [state, latest, next, expected] of cases) {
      // The first job keeps the status it had when the CA took over.
      const row = { job_id: jobId, agent_id: jobId, issuer_id: jobId, enrollment_id: "e", certificate_id: "c", job_status: "awaiting_issuer",
        enrollment_state: state, latest_job_status: latest, next_poll_at: next, certificate_status: "provisioning", fingerprint_sha256: null };
      const answers = [{ rows: [] }, { rows: [{ n: 0 }] }, { rows: [{ installed: 0 }] }, { rows: [] }, { rows: [row] }];
      const result = await loadAdcsReality({ query: async () => answers.shift() }, "workspace", { issueJobId: jobId, agentId: jobId, issuerId: jobId });
      assert.equal(result.storeIssuance.stalled, expected, `${state} ${latest}`);
      assert.equal(result.storeIssuance.awaitingApproval, latest === "pending_approval", `${state} ${latest}`);
    }
  });

  it("does not adopt a store issue outside the selected agent or issuer", async () => {
    const answers = [{ rows: [] }, { rows: [{ n: 0 }] }, { rows: [{ installed: 0 }] }, { rows: [] }, { rows: [] }];
    const id = "11111111-1111-4111-8111-111111111111";
    const result = await loadAdcsReality({ query: async () => answers.shift() }, "workspace", { issueJobId: id, agentId: id, issuerId: id });
    assert.equal(result.storeIssuance, null);
  });

  it("counts only enrollments that reached the install step", async () => {
    const answers = [
      { rows: [] },
      { rows: [{ n: 1 }] },
      { rows: [{ installed: 2 }] },
      { rows: [] },
    ];
    const pool = { query: async () => answers.shift() };
    const adcs = await loadAdcsReality(pool, "w");
    assert.equal(adcs.profiles, 1);
    assert.equal(adcs.installedEnrollments, 2);
    assert.deepEqual(adcs.enrollments, {
      overdue: { count: 0, oldestDueAt: null },
    });
  });
});

describe("loadAdcsReality issuer facts", () => {
  it("reports why a check failed without exposing the raw preflight", async () => {
    const issuerRow = {
      id: "i1",
      name: "Corp CA",
      confirmed: false,
      current_version: 0,
      last_preflight: {
        caConfig: "ca01.corp.example.com\\Corp CA",
        template: "WebServer",
        templateCheck: { verdict: "unsafe", reasons: ["template_not_found"] },
        caCheck: { verdict: "safe", reasons: [] },
        caCertificates: [{ keySha256: "secret-ish" }],
      },
    };
    const answers = [
      { rows: [issuerRow, { id: "i2", name: "Draft", current_version: 0, last_preflight: null }] },
      { rows: [{ n: 0 }] },
      { rows: [{ installed: 0 }] },
      { rows: [] },
    ];
    const pool = { query: async () => answers.shift() };
    const { issuers } = await loadAdcsReality(pool, "w");
    assert.deepEqual(issuers[0], {
      id: "i1",
      name: "Corp CA",
      confirmed: false,
      safe: false,
      configured: false,
      checked: true,
      caConfig: "ca01.corp.example.com\\Corp CA",
      template: "WebServer",
      reasons: ["template_not_found"],
      createdAt: null,
      existedBeforeSession: false,
      profileCount: 0,
      attachedCertificates: 0,
      installedIisEnrollments: 0,
      revalidationRequired: false,
      checkedAfterPin: null,
      preflightExpiresAt: null,
    });
    assert.equal(issuers[1].checked, false);
    assert.deepEqual(issuers[1].reasons, []);
    assert.equal(issuers[1].caConfig, null);
  });
});
const NOW = Date.parse("2026-10-21T12:00:00.000Z");
const minutesAgo = (m) => new Date(NOW - m * 60 * 1000).toISOString();
const snapshotBytes = (pollInterval) =>
  Buffer.from(JSON.stringify(pollInterval === undefined ? {} : { pollInterval }));

describe("loadOverdueEnrollments", () => {
  it("returns zero for an empty workspace", async () => {
    const pool = { query: async () => ({ rows: [] }) };
    assert.deepEqual(await loadOverdueEnrollments(pool, "w", { now: NOW }), {
      count: 0,
      oldestDueAt: null,
    });
  });

  it("scopes by workspace and excludes active jobs, human waits and future polls", async () => {
    let seen;
    const pool = {
      query: async (sql, params) => {
        seen = { sql, params };
        return { rows: [] };
      },
    };
    await loadOverdueEnrollments(pool, "w1", { now: NOW });
    assert.equal(seen.params[0], "w1");
    assert.ok(seen.params[1].includes("pending_issuance"));
    assert.ok(!seen.params[1].includes("installed"));
    assert.equal(seen.params[2].toISOString(), minutesAgo(5));
    assert.ok(seen.params[3].includes("pending_approval"));
    assert.ok(seen.params[3].includes("orphaned_unknown_effect"), "a lost job waits for an operator");
    assert.match(seen.sql, /e\.workspace_id = \$1/);
    assert.match(seen.sql, /next_poll_at <= \$3/);
    assert.match(seen.sql, /operator_request_id IS NOT NULL/);
  });

  it("applies twice the snapshot poll interval with a five minute floor", async () => {
    const pool = {
      query: async () => ({
        rows: [
          // Default 900 s interval: grace is 30 min. 20 min late is not overdue.
          { next_poll_at: minutesAgo(20), snapshot_bytes: snapshotBytes() },
          // 60 s interval: grace is the 5 min floor. 6 min late is overdue.
          { next_poll_at: minutesAgo(6), snapshot_bytes: snapshotBytes(60) },
          // Default interval, 45 min late is overdue and the oldest.
          { next_poll_at: minutesAgo(45), snapshot_bytes: snapshotBytes(900) },
          // Unreadable snapshot falls back to the default interval.
          { next_poll_at: minutesAgo(31), snapshot_bytes: Buffer.from("nope") },
        ],
      }),
    };
    assert.deepEqual(await loadOverdueEnrollments(pool, "w", { now: NOW }), {
      count: 3,
      oldestDueAt: minutesAgo(45),
    });
  });
});

describe("loadOutboxBacklog", () => {
  it("returns zero and no timestamp when nothing is waiting", async () => {
    const pool = { query: async () => ({ rows: [{ n: 0, oldest: null }] }) };
    assert.deepEqual(await loadOutboxBacklog(pool, "w", { now: NOW }), {
      count: 0,
      oldestAt: null,
    });
  });

  it("reports the count and oldest due time, scoped and with a five minute cutoff", async () => {
    let seen;
    const pool = {
      query: async (sql, params) => {
        seen = { sql, params };
        return { rows: [{ n: 3, oldest: new Date(NOW - 3600000) }] };
      },
    };
    assert.deepEqual(await loadOutboxBacklog(pool, "w1", { now: NOW }), {
      count: 3,
      oldestAt: minutesAgo(60),
    });
    assert.equal(seen.params[0], "w1");
    assert.equal(seen.params[1].toISOString(), minutesAgo(5));
    assert.match(seen.sql, /status = 'pending'/);
    assert.match(seen.sql, /next_retry_at <= \$2/);
    assert.match(seen.sql, /claimed_until IS NULL OR claimed_until < \$3/);
  });

  it("is attached to the distribution reality", async () => {
    const answers = [
      { rows: [{ groups: 1, bindings: 0, verified_rollouts: 0 }] },
      { rows: [] },
      { rows: [{ n: 2, oldest: minutesAgo(10) }] },
    ];
    const pool = { query: async () => answers.shift() };
    const distribution = await loadDistributionReality(pool, "w", { now: NOW });
    assert.equal(distribution.groups, 1);
    assert.equal(distribution.verified, false);
    assert.deepEqual(distribution.items, []);
    assert.deepEqual(distribution.outboxBacklog, {
      count: 2,
      oldestAt: minutesAgo(10),
    });
  });
});

describe("loadCertopsReality", () => {
  it("lists the clusters whose controller has reported", async () => {
    const pool = {
      query: async () => ({
        rows: [
          {
            cluster_id: "prod-eu",
            last_reported_at: "2026-10-19T10:00:00.000Z",
          },
        ],
      }),
    };
    assert.deepEqual(await loadControllerReality(pool, "w"), {
      clusters: [
        { clusterId: "prod-eu", lastReportedAt: "2026-10-19T10:00:00.000Z" },
      ],
    });
  });
  it("returns null (unknown) when CertOps is not enabled", async () => {
    assert.equal(
      await loadCertopsReality(null, {
        workspaceId: "w",
        role: "admin",
        enabled: false,
      }),
      null,
    );
    assert.equal(
      await loadCertopsReality(null, {
        workspaceId: "w",
        role: "admin",
        enabled: "unknown",
      }),
      null,
    );
  });

  it("does not expose agent topology to viewers", async () => {
    assert.equal(
      await loadCertopsReality(null, {
        workspaceId: "w",
        role: "viewer",
        enabled: true,
      }),
      null,
    );
  });
});

describe("session certificates", () => {
  const JOB = "11111111-1111-1111-1111-111111111111";

  it("reads the managed certificate and token of a job", async () => {
    let sql = "";
    const pool = {
      query: async (text) => {
        sql = text;
        return {
          rows: [
            {
              id: JOB,
              operation: "issue",
              status: "succeeded",
              mode: "real",
              certificate_status: "active",
              certificate_id: "22222222-2222-2222-2222-222222222222",
              certificate_token_id: 97,
            },
          ],
        };
      },
    };
    const job = await loadJobStatus(pool, "w", JOB);
    assert.equal(job.certificateId, "22222222-2222-2222-2222-222222222222");
    assert.equal(job.tokenId, 97);
    assert.match(sql, /mc\.token_id/);
  });

  it("tells an order placed before the session from one placed during it", async () => {
    const pool = {
      query: async () => ({
        rows: [{ id: JOB, status: "succeeded", created_at: new Date("2026-12-25T09:00:00.000Z") }],
      }),
    };
    const existed = async (options) =>
      (await loadJobStatus(pool, "w", JOB, options)).existedBeforeSession;
    assert.equal(await existed({ since: "2026-12-25T09:00:00.001Z" }), true);
    assert.equal(await existed({ since: "2026-12-25T09:00:00.000Z" }), false);
    assert.equal(await existed(), false);
  });

  it("reports no token while the certificate has none", async () => {
    const pool = {
      query: async () => ({
        rows: [{ id: JOB, certificate_id: "c1", certificate_token_id: null }],
      }),
    };
    assert.equal((await loadJobStatus(pool, "w", JOB)).tokenId, null);
  });

  it("collects job certificates once and tags their source", async () => {
    const pool = { query: async () => ({ rows: [] }) };
    const out = await loadSessionCertificates(pool, "w", {
      jobs: [
        { job: { certificateId: "c1", tokenId: 5 }, source: "issue" },
        { job: { certificateId: "c1", tokenId: 5 }, source: "publish" },
        { job: { certificateId: "c2", tokenId: null }, source: "publish" },
        { job: null, source: "issue" },
      ],
    });
    assert.deepEqual(out, [
      { certificateId: "c1", tokenId: 5, source: "issue" },
      { certificateId: "c2", tokenId: null, source: "publish" },
    ]);
  });

  it("adds enrollments started since the session began, scoped to the workspace", async () => {
    const seen = [];
    const pool = {
      query: async (sql, params) => {
        seen.push({ sql, params });
        return { rows: [{ certificate_id: "c9", token_id: 41 }] };
      },
    };
    const since = "2026-10-22T10:00:00.000Z";
    const out = await loadSessionCertificates(pool, "w", { since });
    assert.deepEqual(out, [
      { certificateId: "c9", tokenId: 41, source: "enrollment" },
    ]);
    assert.deepEqual(seen[0].params, ["w", since, null, null]);
    assert.match(seen[0].sql, /e\.workspace_id = \$1/);
  });

  it("scopes enrollment certificates to the selected issuer and agent", async () => {
    const seen = [];
    const pool = { query: async (sql, params) => { seen.push({ sql, params }); return { rows: [] }; } };
    const issuer = "11111111-1111-4111-8111-111111111111";
    const agent = "22222222-2222-4222-8222-222222222222";
    const since = "2026-10-22T10:00:00.000Z";
    await loadSessionCertificates(pool, "w", { since, adcsIssuerId: issuer, agentId: agent });
    assert.deepEqual(seen[0].params, ["w", since, issuer, agent]);
    assert.match(seen[0].sql, /e\.issuer_id = \$3::uuid/);
    assert.match(seen[0].sql, /e\.agent_id = \$4::uuid/);
  });

  it("does not query enrollments without a session start", async () => {
    let asked = false;
    const pool = {
      query: async () => {
        asked = true;
        return { rows: [] };
      },
    };
    assert.deepEqual(await loadSessionCertificates(pool, "w", {}), []);
    assert.equal(asked, false);
  });

  describe("certificates attached to a profile of this session", () => {
    const ISSUER = "44444444-4444-4444-4444-444444444444";
    const since = "2026-10-22T10:00:00.000Z";
    // Answers the enrollment query empty and the profile query with `rows`.
    const poolWith = (rows) => {
      const seen = [];
      return {
        seen,
        query: async (sql, params) => {
          seen.push({ sql, params });
          return { rows: /certificate_profiles/.test(sql) ? rows : [] };
        },
      };
    };

    it("lists them before any enrollment exists", async () => {
      const pool = poolWith([
        { certificate_id: "c1", token_id: 12 },
        { certificate_id: "c2", token_id: null },
      ]);
      const out = await loadSessionCertificates(pool, "w", { since });
      assert.deepEqual(out, [
        { certificateId: "c1", tokenId: 12, source: "profile" },
        { certificateId: "c2", tokenId: null, source: "profile" },
      ]);
    });

    it("scopes to AD CS profiles created in the session, in this workspace", async () => {
      const pool = poolWith([]);
      await loadSessionCertificates(pool, "w", { since });
      const q = pool.seen.find((s) => /certificate_profiles/.test(s.sql));
      assert.deepEqual(q.params, ["w", null, since]);
      assert.match(q.sql, /mc\.workspace_id = \$1/);
      assert.match(q.sql, /i\.kind = 'adcs'/);
      assert.match(q.sql, /p\.created_at >= \$3/);
      assert.match(q.sql, /NOT IN \('decommissioned'\)/);
    });

    it("follows the issuer the operator chose to reuse, and ignores a malformed id", async () => {
      const chosen = poolWith([]);
      await loadSessionCertificates(chosen, "w", {
        since,
        adcsIssuerId: ISSUER,
      });
      const q = chosen.seen.find((s) => /certificate_profiles/.test(s.sql));
      assert.deepEqual(q.params, ["w", ISSUER, since]);

      const bad = poolWith([]);
      await loadSessionCertificates(bad, "w", {
        since,
        adcsIssuerId: "x' OR 1=1",
      });
      const b = bad.seen.find((s) => /certificate_profiles/.test(s.sql));
      assert.equal(b.params[1], null);
    });

    it("lists a certificate once when it is both enrolled and attached", async () => {
      const pool = {
        query: async () => ({ rows: [{ certificate_id: "c9", token_id: 41 }] }),
      };
      const out = await loadSessionCertificates(pool, "w", { since });
      assert.deepEqual(out, [
        { certificateId: "c9", tokenId: 41, source: "enrollment" },
      ]);
    });

    it("asks for nothing without a session start or a chosen issuer", async () => {
      let asked = false;
      const pool = {
        query: async () => {
          asked = true;
          return { rows: [] };
        },
      };
      await loadSessionCertificates(pool, "w", {});
      assert.equal(asked, false);
    });
  });
});
