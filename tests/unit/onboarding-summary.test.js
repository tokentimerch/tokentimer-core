const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  buildSummary,
  summarizeContactGroups,
  reachableGroupIds,
  tokenGroupMap,
  splitExisting,
} = require("../../apps/api/services/onboarding/summary");

const emailContact = { id: "c1", details: { email: "ops@example.com" }, email: "ops@example.com" };
const phoneOnly = { id: "c2", details: {} };

describe("onboarding summary helpers", () => {
  it("only counts groups that can reach an email recipient", () => {
    const summary = summarizeContactGroups(
      {
        contact_groups: [
          { id: "g1", name: "Ops", email_contact_ids: ["c1"] },
          { id: "g2", name: "Phones", email_contact_ids: ["c2"] },
          { id: "g3", name: "Hook", webhook_names: ["x"] },
        ],
        default_contact_group_id: "g1",
        email_alerts_enabled: true,
      },
      [emailContact, phoneOnly],
    );
    assert.equal(summary.count, 3);
    assert.equal(summary.withEmailRecipient, 1);
    assert.equal(summary.defaultHasEmailRecipient, true);
  });

  it("does not treat a default group without an email recipient as ready", () => {
    const summary = summarizeContactGroups(
      {
        contact_groups: [{ id: "g2", name: "Phones", email_contact_ids: ["c2"] }],
        default_contact_group_id: "g2",
      },
      [emailContact, phoneOnly],
    );
    assert.equal(summary.defaultHasEmailRecipient, false);
  });

  it("handles a missing default group and missing settings", () => {
    const noDefault = summarizeContactGroups(
      { contact_groups: [{ id: "g1", name: "Ops", email_contact_ids: ["c1"] }] },
      [emailContact],
    );
    assert.equal(noDefault.defaultHasEmailRecipient, false);
    assert.equal(noDefault.withEmailRecipient, 1);

    const empty = summarizeContactGroups(undefined, []);
    assert.equal(empty.count, 0);
    assert.equal(empty.defaultHasEmailRecipient, false);
    assert.equal(empty.emailAlertsEnabled, null);
  });

  it("reports which referenced ids still exist", () => {
    assert.deepEqual(splitExisting([1, 2, 3], [2]), {
      existing: [2],
      missing: [1, 3],
    });
    assert.deepEqual(splitExisting(["a"], ["a"]), {
      existing: ["a"],
      missing: [],
    });
  });

  it("reports asset-step ids separately from all token ids", async () => {
    const seen = [];
    const pool = {
      query: async (sql, params) => {
        if (sql.includes("FROM tokens WHERE workspace_id = $1 AND id = ANY")) {
          seen.push(params[1]);
          return { rows: [{ id: 5 }, { id: 9 }] };
        }
        if (sql.includes("COUNT(*)")) return { rows: [{ n: 2 }] };
        if (sql.includes("COUNT(DISTINCT")) return { rows: [{ n: 0 }] };
        return { rows: [] };
      },
    };
    const summary = await buildSummary(pool, {
      workspaceId: "w1",
      refs: { tokenIds: [5, 9], assetTokenIds: [9, 11] },
    });
    assert.deepEqual(summary.references.tokenIds.existing, [5, 9]);
    assert.deepEqual(summary.references.assetTokenIds, {
      existing: [9],
      missing: [11],
    });
    assert.equal(seen.length, 1);

    const legacy = await buildSummary(pool, {
      workspaceId: "w1",
      refs: { tokenIds: [5] },
    });
    assert.deepEqual(legacy.references.assetTokenIds, {
      existing: [],
      missing: [],
    });
  });
});

describe("groups attached to session items", () => {
  const settings = {
    contact_groups: [
      { id: "g1", name: "Ops", email_contact_ids: ["c1"] },
      { id: "g2", name: "Nobody", email_contact_ids: ["c2"] },
    ],
    default_contact_group_id: "g1",
  };

  it("counts configured contacts separately from reachable expiry groups", async () => {
    const disabled = {
      ...settings,
      email_alerts_enabled: false,
      plan: "team",
      webhook_urls: [{ name: "channel", url: "https://example.test/hook" }],
      contact_groups: [...settings.contact_groups, { id: "hook", webhook_names: ["channel"] }],
    };
    const pool = {
      async query(sql, params) {
        if (sql.includes("FROM workspace_settings")) return { rows: [disabled] };
        if (sql.includes("FROM workspace_contacts")) {
          assert.equal(params[0], "w1");
          return { rows: [emailContact] };
        }
        if (sql.includes("token_contact_groups")) {
          return { rows: [
            { token_id: 51, contact_group_id: "g1" },
            { token_id: 52, contact_group_id: "g1" },
            { token_id: 52, contact_group_id: "hook" },
          ] };
        }
        return { rows: sql.includes("COUNT(") ? [{ n: 0 }] : [] };
      },
    };
    const summarize = () => buildSummary(pool, {
      workspaceId: "w1",
      certops: { observedCertificates: { items: [{ tokenId: 51 }, { tokenId: 52 }] } },
    });
    const first = await summarize();
    assert.equal(first.alerts.contactGroups.defaultHasEmailRecipient, true);
    assert.equal(first.alerts.contactGroups.defaultHasRecipient, false);
    assert.deepEqual(first.references.tokenGroups, { 51: [], 52: ["hook"] });
    disabled.default_contact_group_id = "hook";
    const next = await summarize();
    assert.equal(next.alerts.contactGroups.defaultHasRecipient, true);
    assert.deepEqual(next.references.tokenGroups, { 51: [], 52: ["hook"] });
    assert.equal(JSON.stringify(next).includes("example.test"), false);
  });

  it("lists only groups that exist and reach a recipient", () => {
    const reachable = reachableGroupIds(settings, [emailContact, phoneOnly]);
    assert.deepEqual([...reachable], ["g1"]);
  });

  it("maps a token with no group row to an empty list", () => {
    const reachable = reachableGroupIds(settings, [emailContact, phoneOnly]);
    const map = tokenGroupMap(
      [5, 6, 7],
      [
        { token_id: 5, contact_group_id: "g1" },
        { token_id: 5, contact_group_id: "g1" },
        { token_id: 6, contact_group_id: "g2" },
        { token_id: 6, contact_group_id: "gone" },
        { token_id: 99, contact_group_id: "g1" },
      ],
      reachable,
    );
    assert.deepEqual(map, { 5: ["g1"], 6: [], 7: [] });
  });

  it("exposes tokenGroups for session tokens and monitor certificates", async () => {
    const memberQueries = [];
    const pool = {
      query: async (sql, params) => {
        if (sql.includes("token_contact_groups")) {
          memberQueries.push(params[1]);
          return { rows: [{ token_id: 5, contact_group_id: "g1" }] };
        }
        if (sql.includes("FROM workspace_settings")) {
          return { rows: [settings] };
        }
        if (sql.includes("FROM workspace_contacts")) {
          return { rows: [emailContact, phoneOnly] };
        }
        if (sql.includes("FROM domain_monitors") && sql.includes("ORDER BY")) {
          return {
            rows: [
              { id: "11111111-1111-1111-1111-111111111111", token_id: 8 },
            ],
          };
        }
        if (sql.includes("FROM domain_monitors")) {
          return {
            rows: [{ id: "11111111-1111-1111-1111-111111111111" }],
          };
        }
        if (sql.includes("FROM tokens WHERE workspace_id = $1 AND id = ANY")) {
          return { rows: [{ id: 5 }] };
        }
        if (sql.includes("COUNT(*)")) return { rows: [{ n: 1 }] };
        if (sql.includes("COUNT(DISTINCT")) return { rows: [{ n: 0 }] };
        return { rows: [] };
      },
    };
    const summary = await buildSummary(pool, {
      workspaceId: "w1",
      refs: {
        tokenIds: [5],
        monitorIds: ["11111111-1111-1111-1111-111111111111"],
      },
    });
    assert.deepEqual(summary.references.tokenGroups, { 5: ["g1"], 8: [] });
    assert.deepEqual(memberQueries[0].sort(), [5, 8]);
  });

  it("reads the groups of CertOps session certificates too", async () => {
    const memberQueries = [];
    const pool = {
      query: async (sql, params) => {
        if (sql.includes("token_contact_groups")) {
          memberQueries.push(params[1]);
          return { rows: [{ token_id: 41, contact_group_id: "g1" }] };
        }
        if (sql.includes("FROM workspace_settings")) return { rows: [settings] };
        if (sql.includes("FROM workspace_contacts")) {
          return { rows: [emailContact, phoneOnly] };
        }
        if (sql.includes("COUNT(*)")) return { rows: [{ n: 0 }] };
        if (sql.includes("COUNT(DISTINCT")) return { rows: [{ n: 0 }] };
        return { rows: [] };
      },
    };
    const summary = await buildSummary(pool, {
      workspaceId: "w1",
      refs: {},
      certops: {
        sessionCertificates: [
          { certificateId: "c1", tokenId: 41, source: "issue" },
          { certificateId: "c2", tokenId: 42, source: "issue" },
          { certificateId: "c3", tokenId: null, source: "issue" },
        ],
      },
    });
    assert.deepEqual(summary.references.tokenGroups, { 41: ["g1"], 42: [] });
    assert.deepEqual(memberQueries[0].sort(), [41, 42]);
  });

  it("reads the groups of the certificates an agent or controller reported", async () => {
    const memberQueries = [];
    const pool = {
      query: async (sql, params) => {
        if (sql.includes("token_contact_groups")) {
          memberQueries.push(params[1]);
          return { rows: [{ token_id: 51, contact_group_id: "g1" }] };
        }
        if (sql.includes("FROM workspace_settings"))
          return { rows: [settings] };
        if (sql.includes("FROM workspace_contacts")) {
          return { rows: [emailContact, phoneOnly] };
        }
        if (sql.includes("COUNT(*)")) return { rows: [{ n: 0 }] };
        if (sql.includes("COUNT(DISTINCT")) return { rows: [{ n: 0 }] };
        return { rows: [] };
      },
    };
    const summary = await buildSummary(pool, {
      workspaceId: "w1",
      refs: {},
      certops: {
        observedCertificates: {
          total: 3,
          items: [
            { certificateId: "c1", tokenId: 51, source: "agent_filesystem" },
            { certificateId: "c2", tokenId: 52, source: "cert_manager" },
            { certificateId: "c3", tokenId: null, source: "agent_windows" },
          ],
        },
      },
    });
    assert.deepEqual(summary.references.tokenGroups, { 51: ["g1"], 52: [] });
    assert.deepEqual(memberQueries[0].sort(), [51, 52]);
  });

  it("skips the membership query when the session holds no tokens", async () => {
    let asked = false;
    const pool = {
      query: async (sql) => {
        if (sql.includes("token_contact_groups")) asked = true;
        if (sql.includes("COUNT(*)")) return { rows: [{ n: 0 }] };
        if (sql.includes("COUNT(DISTINCT")) return { rows: [{ n: 0 }] };
        return { rows: [] };
      },
    };
    const summary = await buildSummary(pool, { workspaceId: "w1", refs: {} });
    assert.deepEqual(summary.references.tokenGroups, {});
    assert.equal(asked, false);
  });
});