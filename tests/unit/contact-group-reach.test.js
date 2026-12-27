"use strict";

const { describe, it, before, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const root = path.resolve(__dirname, "../..");
const {
  unreachableContactGroups,
  unreachableGroupsForAsset,
  whatsAppConfigured,
} = require("../../packages/recipient-verification/groupReach");
const api = require("../../apps/api/src/shared/contactGroups.js");

const WORKSPACE = "11111111-1111-4111-8111-111111111111";
const CONTACTS = {
  mail: { email: "mail@example.test", whatsapp: null },
  phone: { email: null, whatsapp: "+41790000000" },
  blank: { email: null, whatsapp: null },
  pending: { email: "pending@example.test", whatsapp: null },
};
const ENV_KEYS = [
  "NODE_ENV",
  "WHATSAPP_DRY_RUN",
  "RECIPIENT_VERIFICATION_MODE",
  "TWILIO_ACCOUNT_SID",
  "TWILIO_AUTH_TOKEN",
  "TWILIO_WHATSAPP_FROM",
  "TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRES",
  "TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRED",
  "SESSION_SECRET",
];

function clientWith({
  confirmed = [],
  twilio = null,
  verification = null,
  systemSettings = true,
} = {}) {
  const queries = [];
  return {
    queries,
    query: async (sql, params) => {
      queries.push(sql);
      if (sql.includes("to_regclass('system_settings')")) {
        return { rows: [{ present: systemSettings }] };
      }
      if (sql.includes("FROM system_settings")) {
        assert.ok(systemSettings, "reads a table that does not exist");
        return { rows: [{ auth: Boolean(twilio), sender: Boolean(twilio), expires: twilio?.expires }] };
      }
      if (sql.includes("phone_e164 AS whatsapp")) {
        assert.equal(params[0], WORKSPACE);
        return {
          rows: params[1]
            .filter((id) => CONTACTS[id])
            .map((id) => ({ id, ...CONTACTS[id] })),
        };
      }
      if (verification) return verification();
      const isConfirmed =
        sql.includes("RV_DELIVERY_LOOKUP") && confirmed.includes(params[1]);
      return {
        rows: isConfirmed ? [{ status: "verified", consent_at: new Date() }] : [],
      };
    },
  };
}

const reach = (client, group, extra = {}) =>
  unreachableContactGroups(client, {
    workspaceId: WORKSPACE,
    contactGroups: [{ id: "g", ...group }],
    webhookUrls: [{ name: "ops" }],
    ...extra,
  }).then((map) => map.get("g") || null);

describe("contact groups that cannot alert anybody", () => {
  let saved;
  beforeEach(() => {
    saved = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));
    for (const key of ENV_KEYS) delete process.env[key];
    process.env.SESSION_SECRET = "contact-group-reach-test";
  });
  afterEach(() => {
    for (const key of ENV_KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  });

  it("needs a contact with an address or a webhook of the workspace", async () => {
    const client = clientWith();
    assert.equal(await reach(client, {}), "no_recipient");
    assert.equal(
      await reach(client, { email_contact_ids: ["deleted"] }),
      "no_recipient",
    );
    assert.equal(
      await reach(client, { email_contact_ids: ["blank"] }),
      "no_recipient",
    );
    assert.equal(
      await reach(client, { webhook_names: ["removed"] }),
      "no_recipient",
    );
    assert.equal(await reach(client, { webhook_names: ["ops"] }), null);
    assert.equal(await reach(client, { webhook_name: "ops" }), null);
    assert.equal(await reach(client, { email_contact_ids: ["mail"] }), null);
  });

  it("counts WhatsApp contacts only when WhatsApp can be used", async () => {
    const group = { whatsapp_contact_ids: ["phone"] };
    assert.equal(await reach(clientWith(), group), "whatsapp_unavailable");
    assert.equal(await reach(clientWith({ twilio: true }), group), null);
    assert.equal(
      await reach(clientWith({ twilio: true }), group, { whatsapp: false }),
      "whatsapp_unavailable",
    );
    assert.equal(
      await whatsAppConfigured(clientWith({ systemSettings: false })),
      false,
    );
    process.env.TWILIO_ACCOUNT_SID = "AC-test";
    process.env.TWILIO_AUTH_TOKEN = "test-value";
    assert.equal(await whatsAppConfigured(clientWith()), false);
    process.env.TWILIO_WHATSAPP_FROM = "+15550000000";
    assert.equal(await whatsAppConfigured(clientWith()), true);
  });

  it("follows the workspace email switch", async () => {
    const off = { email: false };
    const client = clientWith();
    assert.equal(
      await reach(client, { email_contact_ids: ["mail"], whatsapp_contact_ids: ["phone"] }, off),
      "whatsapp_unavailable",
    );
    assert.equal(
      await reach(client, { email_contact_ids: ["mail"] }, off),
      "email_disabled",
    );
    assert.equal(
      await reach(
        client,
        { email_contact_ids: ["mail"], webhook_names: ["ops"] },
        off,
      ),
      null,
    );
  });

  it("requires the WhatsApp template for the matching expiry window", async () => {
    const group = { whatsapp_contact_ids: ["phone"] };
    const before = { whatsappTemplate: "expires" };
    const after = { whatsappTemplate: "expired" };
    const client = clientWith({ twilio: { expires: true } });
    assert.equal(await reach(client, group, before), null);
    assert.equal(await reach(client, group, after), "whatsapp_unavailable");
    process.env.TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRED = "HX-test";
    assert.equal(await reach(client, group, after), null);
    process.env.WHATSAPP_DRY_RUN = "true";
    assert.equal(await reach(clientWith(), group, before), null);
  });

  it("needs one confirmed contact when verification is enforced", async () => {
    process.env.RECIPIENT_VERIFICATION_MODE = "enforce";
    const group = { email_contact_ids: ["pending", "mail"] };
    assert.equal(
      await reach(clientWith(), group),
      "recipients_not_confirmed",
    );
    assert.equal(await reach(clientWith({ confirmed: ["mail"] }), group), null);
    process.env.RECIPIENT_VERIFICATION_MODE = "off";
    assert.equal(await reach(clientWith(), group), null);
  });

  it("leaves a verification check that does not answer to normal retries", async () => {
    process.env.RECIPIENT_VERIFICATION_MODE = "enforce";
    const client = clientWith({
      verification: () => {
        throw new Error("connection lost");
      },
    });
    assert.equal(await reach(client, { email_contact_ids: ["mail"] }), null);
  });

  it("does not query anything for an asset without a group of its own", async () => {
    const client = clientWith();
    const result = await unreachableGroupsForAsset(client, {
      workspaceId: WORKSPACE,
      settings: { contact_groups: [{ id: "g" }], default_contact_group_id: "g" },
      assignedIds: [],
    });
    assert.equal(result.size, 0);
    assert.equal(client.queries.length, 0);
  });
});

describe("workspace default for groups that cannot alert anybody", () => {
  const copies = {};
  before(async () => {
    copies.api = api.resolveContactGroupsForAsset;
    copies.worker = (
      await import(
        pathToFileURL(
          path.join(root, "apps/worker/src/shared/contactGroups.js"),
        ).href
      )
    ).resolveContactGroupsForAsset;
  });
  const contactGroups = ["a", "b", "default"].map((id) => ({ id }));
  const cases = [
    ["keeps the groups when all of them work", ["a", "b"], [], ["a", "b"]],
    ["keeps every group while one of them works", ["a", "b"], ["a"], ["a", "b"]],
    ["uses the default when none works", ["a", "b"], ["a", "b"], ["default"]],
    [
      "keeps the groups when the default does not work either",
      ["a"],
      ["a", "default"],
      ["a"],
    ],
    ["uses the default for a deleted group", ["gone"], [], ["default"]],
  ];
  for (const copy of ["api", "worker"]) {
    for (const [title, assignedIds, unreachable, expected] of cases) {
      it(`${copy}: ${title}`, () => {
        const resolved = copies[copy]({
          contactGroups,
          assignedIds,
          defaultContactGroupId: "default",
          unreachableGroups: new Map(unreachable.map((id) => [id, "no_recipient"])),
        });
        assert.deepEqual(
          resolved.map((group) => group.id),
          expected,
        );
      });
    }
  }
});
