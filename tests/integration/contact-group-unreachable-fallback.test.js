"use strict";

// Runs the real queue and delivery workers against a local mail and webhook
// receiver. Nothing leaves this computer.
const http = require("node:http");
const net = require("node:net");
const { randomBytes, randomUUID } = require("node:crypto");
const { expect, request, TestEnvironment, TestUtils } = require("./setup");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";
const DAY_MS = 86400000;

function startMailReceiver(messages, onStored) {
  const server = net.createServer((socket) => {
    let buffered = "";
    let data = false;
    let to = [];
    let text = "";
    socket.setEncoding("utf8");
    socket.on("error", () => {});
    socket.write("220 local\r\n");
    socket.on("data", (chunk) => {
      buffered += chunk;
      let end;
      while ((end = buffered.indexOf("\r\n")) >= 0) {
        const line = buffered.slice(0, end);
        buffered = buffered.slice(end + 2);
        if (data) {
          if (line === ".") {
            data = false;
            const message = { to, text };
            messages.push(message);
            to = [];
            text = "";
            Promise.resolve().then(() => onStored(message)).then(
              () => socket.write("250 stored\r\n"),
              () => socket.write("451 fixture failed\r\n"),
            );
          } else {
            text += `${line}\n`;
          }
        } else if (/^EHLO|^HELO/i.test(line)) {
          socket.write("250-local\r\n250 AUTH PLAIN LOGIN\r\n");
        } else if (/^AUTH/i.test(line)) {
          socket.write("235 ok\r\n");
        } else if (/^RCPT TO/i.test(line)) {
          to.push(line.match(/<([^>]+)>/)[1].toLowerCase());
          socket.write("250 ok\r\n");
        } else if (/^DATA/i.test(line)) {
          data = true;
          socket.write("354 go\r\n");
        } else if (/^QUIT/i.test(line)) {
          socket.end("221 bye\r\n");
        } else {
          socket.write("250 ok\r\n");
        }
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

describe("Contact groups that cannot alert anybody", function () {
  this.timeout(300000);

  const messages = [];
  const hooks = [];
  let hookStatus = 200;
  let mailServer;
  let beforeMailReceipt;
  let hookServer;
  let user;
  const unique = randomUUID().slice(0, 8);
  const address = (name) => `${name}-${unique}@example.test`;

  before(async () => {
    await TestEnvironment.setup();
    user = await TestUtils.createAuthenticatedUser();
    mailServer = await startMailReceiver(messages, message => beforeMailReceipt?.(message));
    hookServer = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        hooks.push(req.url);
        res.writeHead(hookStatus, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    await new Promise((resolve) => hookServer.listen(0, "127.0.0.1", resolve));
  });

  after(async () => {
    mailServer?.close();
    hookServer?.close();
    if (user) await TestUtils.cleanupTestUser(user.email, user.cookie);
  });

  const as = (method, url) => request(BASE)[method](url).set("Cookie", user.cookie);
  const rows = async (sql, params) =>
    (await TestUtils.execQuery(sql, params)).rows;

  function workerEnv(extra) {
    return {
      ...process.env,
      NODE_ENV: "development",
      SMTP_HOST: "127.0.0.1",
      SMTP_PORT: String(mailServer.address().port),
      SMTP_USER: "test@example.test",
      SMTP_PASS: "local-test-only",
      SMTP_SECURE: "false",
      SMTP_REQUIRE_TLS: "false",
      FROM_EMAIL: "noreply@example.test",
      WEBHOOK_ALLOW_PRIVATE_IPS: "true",
      WEBHOOK_ALLOW_ALL_HOSTS: "true",
      RECIPIENT_VERIFICATION_MODE: "off",
      WHATSAPP_DRY_RUN: "false",
      TWILIO_ACCOUNT_SID: "",
      TWILIO_AUTH_TOKEN: "",
      TWILIO_WHATSAPP_FROM: "",
      ...extra,
    };
  }
  const run = (script, extra = {}, allowExitCodes = [0, 1]) =>
    TestUtils.runNode("node", [script], "apps/worker", workerEnv(extra), {
      timeoutMs: 120000,
      allowExitCodes,
    });
  const queue = (extra) => run("src/queue-manager.js", extra, [0]);
  const deliver = (extra) => run("src/delivery-worker.js", extra);

  async function runDigestToday(s) {
    // The digest scheduler uses its local weekday, even across UTC midnight.
    await TestUtils.execQuery(
      "UPDATE workspace_settings SET weekly_digest_day = $2 WHERE workspace_id = $1",
      [s.workspaceId, new Date().getDay() || 7],
    );
    await run("src/weekly-digest-runner.js");
  }

  async function contact(workspaceId, name, { phone, email = address(name) } = {}) {
    const created = await as("post", `/api/v1/workspaces/${workspaceId}/contacts`)
      .send({
        first_name: name,
        last_name: "Contact",
        ...(phone ? { phone_e164: phone, details: {} } : { details: { email } }),
      })
      .expect(201);
    return String(created.body.id);
  }

  // One workspace with a "team" group and the "default" group.
  async function scenario(label, { team, fallback, webhooks = [], emailOff, assignedIds = ["team"] }) {
    const workspaceId = await TestUtils.ensureDedicatedTestWorkspace(
      user.cookie,
      `Unreachable ${label} ${unique}`,
    );
    const build = async (id, spec) => ({
      id,
      name: id === "team" ? "Web team" : "Everyone",
      email_contact_ids: await Promise.all(
        (spec.emails || []).map((name) => contact(workspaceId, name)),
      ),
      whatsapp_contact_ids: await Promise.all(
        (spec.phones || []).map((phone) =>
          contact(workspaceId, "phone", { phone }),
        ),
      ),
      ...(spec.webhooks ? { webhook_names: spec.webhooks } : {}),
    });
    const groups = [await build("team", team), await build("default", fallback)];
    await as("put", `/api/v1/workspaces/${workspaceId}/alert-settings`)
      .send({
        contact_groups: groups,
        default_contact_group_id: "default",
        alert_thresholds: [7, 1],
        delivery_window_start: "00:00",
        delivery_window_end: "23:59",
        delivery_window_tz: "UTC",
        ...(emailOff ? { email_alerts_enabled: false } : {}),
      })
      .expect(200);
    // The API refuses private addresses: point the webhooks at the local receiver.
    await TestUtils.execQuery(
      "UPDATE workspace_settings SET webhook_urls = $2::jsonb WHERE workspace_id = $1",
      [
        workspaceId,
        JSON.stringify(
          webhooks.map((name) => ({
            name,
            kind: "generic",
            url: `http://127.0.0.1:${hookServer.address().port}/${label}/${name}`,
          })),
        ),
      ],
    );
    const token = await as("post", "/api/tokens")
      .send({
        name: `${label}-${unique}`,
        expiresAt: new Date(Date.now() + 7 * DAY_MS).toISOString().slice(0, 10),
        type: "api_key",
        category: "key_secret",
        workspace_id: workspaceId,
        contact_group_ids: assignedIds,
      })
      .expect(201);
    return { workspaceId, tokenId: token.body.id, groups, label };
  }

  const setGroup = (s, id, change) =>
    TestUtils.execQuery(
      `UPDATE workspace_settings SET contact_groups = (
         SELECT jsonb_agg(CASE WHEN g->>'id' = $2 THEN g || $3::jsonb ELSE g END)
           FROM jsonb_array_elements(contact_groups) g)
        WHERE workspace_id = $1`,
      [s.workspaceId, id, JSON.stringify(change)],
    );
  const alerts = (s) =>
    rows(
      "SELECT id, threshold_days, status FROM alert_queue WHERE token_id = $1 ORDER BY id",
      [s.tokenId],
    );
  const warnings = (s) =>
    rows(
      `SELECT dedupe_key, title, message FROM operational_notifications
        WHERE workspace_id = $1 AND type = 'contact_group_unreachable'
          AND resolved_at IS NULL ORDER BY dedupe_key`,
      [s.workspaceId],
    );
  // Everything that a retry loop would change.
  const activity = async (s) => ({
    alerts: await rows(
      `SELECT id, status, attempts, next_attempt_at, updated_at
         FROM alert_queue WHERE token_id = $1`,
      [s.tokenId],
    ),
    audits: await rows(
      `SELECT action, COUNT(*)::int AS count FROM audit_events
        WHERE workspace_id = $1 GROUP BY action ORDER BY action`,
      [s.workspaceId],
    ),
    warnings: await warnings(s),
  });
  const mailedTo = (s) =>
    messages
      .filter((message) => message.text.includes(`${s.label}-${unique}`))
      .flatMap((message) => message.to)
      .map((to) => to.replace(`-${unique}@example.test`, ""));
  const hookedTo = (s) =>
    hooks
      .filter((url) => url.startsWith(`/${s.label}/`))
      .map((url) => url.split("/")[2]);
  async function eligibility(s) {
    const list = await as("get", "/api/tokens")
      .query({ workspace_id: s.workspaceId })
      .expect(200);
    const item = list.body.items.find((token) => token.id === s.tokenId);
    return item.alert_state.eligibility;
  }
  async function reachThreshold(s, days) {
    await TestUtils.execQuery(
      "UPDATE tokens SET expiration = CURRENT_DATE + $2::int WHERE id = $1",
      [s.tokenId, days],
    );
  }

  it("uses a reachable group's threshold when another assigned group is empty", async () => {
    const s = await scenario("mixed-thresholds", {
      team: { emails: ["initial-recipient"] },
      fallback: { emails: ["reachable"] },
      assignedIds: ["team", "default"],
    });
    await setGroup(s, "team", { email_contact_ids: [], thresholds: [7] });
    await setGroup(s, "default", { thresholds: [30] });
    await reachThreshold(s, 5);

    const state = await eligibility(s);
    expect(state.status).to.equal("due");
    expect(state.effective_threshold).to.equal(30);

    await queue();
    await deliver();
    expect((await alerts(s)).map(({ threshold_days, status }) => [threshold_days, status]))
      .to.deep.equal([[30, "sent"]]);
    expect(mailedTo(s)).to.deep.equal(["reachable"]);
  });

  it("charges an in-flight delivery to the new owner without resending it", async () => {
    const fixture = await scenario("in-flight transfer", {
      team: { emails: ["in-flight-team"] },
      fallback: { emails: ["in-flight-fallback"] },
    });
    const owner = await TestUtils.createAuthenticatedUser();
    try {
      const target = await TestUtils.ensureDedicatedTestWorkspace(owner.cookie, `Delivery target ${unique}`);
      await TestUtils.execQuery(
        "INSERT INTO workspace_memberships (workspace_id, user_id, role) VALUES ($1,$2,'workspace_manager')",
        [target, user.id],
      );
      let transferred;
      beforeMailReceipt = async message => {
        if (!message.text.includes(`${fixture.label}-${unique}`)) return;
        beforeMailReceipt = null;
        transferred = as("post", `/api/v1/workspaces/${target}/transfer-tokens`)
          .send({ from_workspace_id: fixture.workspaceId, token_ids: [fixture.tokenId] })
          .then(response => response);
        expect((await transferred).status).to.equal(200);
      };
      await queue();
      await deliver();
      expect(transferred).to.exist;
      expect((await transferred).status).to.equal(200);
      await queue();
      await deliver();
      expect(mailedTo(fixture)).to.deep.equal(["in-flight-team"]);
      expect(await rows(
        `SELECT d.user_id, d.workspace_id, q.status FROM alert_delivery_log d
         JOIN alert_queue q ON q.id = d.alert_queue_id
         WHERE d.token_id = $1 AND d.channel = 'email' AND d.status = 'success'`,
        [fixture.tokenId],
      )).to.deep.equal([{ user_id: owner.id, workspace_id: fixture.workspaceId, status: "sent" }]);
    } finally {
      beforeMailReceipt = null;
      await TestUtils.cleanupTestUser(owner.email, owner.cookie);
    }
  });

  it("keeps a missing default local when one owner has multiple workspaces", async () => {
    // The oldest workspace has a default whose id also exists here.
    const other = await scenario("older", {
      team: { emails: ["older-team"] },
      fallback: { emails: ["older-default"] },
    });
    await TestUtils.execQuery(
      "UPDATE workspaces SET created_at = NOW() - INTERVAL '1 day' WHERE id = $1",
      [other.workspaceId],
    );
    const s = await scenario("isolated", {
      team: { emails: ["original"] },
      fallback: { emails: ["not-selected"] },
    });

    // A pending alert must use the current settings at delivery too.
    await queue();
    expect((await alerts(s)).map((a) => a.status)).to.deep.equal(["pending"]);
    await setGroup(s, "team", { email_contact_ids: [] });
    await TestUtils.execQuery(
      "UPDATE workspace_settings SET default_contact_group_id = NULL WHERE workspace_id = $1",
      [s.workspaceId],
    );
    expect((await eligibility(s)).status).to.equal("blocked");
    await deliver();
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal([]);
    expect((await alerts(s)).some((a) => a.status === "sent")).to.equal(false);
    expect(mailedTo(other)).to.deep.equal(["older-team"]);

    // Restoring the original group lets the pending delivery finish.
    await setGroup(s, "team", { email_contact_ids: s.groups[0].email_contact_ids });
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["original"]);
  });

  it("sends once to the default group, warns, and returns to the repaired group", async () => {
    const s = await scenario("emptied", {
      team: { emails: ["leaver"] },
      fallback: { emails: ["everyone"] },
    });
    const leaver = s.groups[0].email_contact_ids[0];

    const impact = await as(
      "get",
      `/api/v1/workspaces/${s.workspaceId}/contact-groups/removal-impact`,
    )
      .query({ contact_id: leaver })
      .expect(200);
    expect(impact.body).to.deep.equal({
      groups: [
        {
          id: "team",
          name: "Web team",
          is_default: false,
          assets: 1,
          agents: 0,
          distributions: 0,
        },
      ],
      default_group: { id: "default", name: "Everyone" },
    });
    await as(
      "delete",
      `/api/v1/workspaces/${s.workspaceId}/contacts/${leaver}`,
    ).expect(200);

    // Two workers of each kind at the same time must not send it twice.
    await Promise.all([queue(), queue()]);
    await Promise.all([deliver(), deliver()]);
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["everyone"]);
    expect((await alerts(s)).map((alert) => alert.status)).to.deep.equal(["sent"]);

    const open = await warnings(s);
    expect(open).to.have.length(1);
    expect(open[0].title).to.include("Web team");
    expect(open[0].message).to.include("Everyone");
    const state = await eligibility(s);
    expect(state.status).to.equal("due");
    expect(state.contact_group_id).to.equal("default");
    expect(state.unreachable_contact_group).to.deep.equal({
      id: "team",
      name: "Web team",
      reason: "no_recipient",
    });

    await setGroup(s, "team", {
      email_contact_ids: [await contact(s.workspaceId, "successor")],
    });
    await queue();
    await deliver();
    expect(await warnings(s)).to.deep.equal([]);
    // The alert already sent stays closed. The next threshold uses the group.
    expect(mailedTo(s)).to.deep.equal(["everyone"]);
    await reachThreshold(s, 1);
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["everyone", "successor"]);
  });

  it("discards an old threshold the fallback does not use and sends its next one", async () => {
    const s = await scenario("oldthreshold", {
      team: { emails: ["original"] },
      fallback: { emails: ["later"] },
    });
    await setGroup(s, "default", { thresholds: [1] });
    await queue();
    const [queued] = await alerts(s);
    expect(queued.threshold_days).to.equal(7);
    await setGroup(s, "team", { email_contact_ids: [] });
    await deliver();
    await deliver();
    const [discard] = await rows(
      "SELECT status, error_message, next_attempt_at FROM alert_queue WHERE id = $1", [queued.id],
    );
    expect(discard).to.deep.equal({
      status: "sent", next_attempt_at: null,
      error_message: "Discarded: default contact group does not use this threshold",
    });
    expect(mailedTo(s)).to.deep.equal([]);
    expect(await rows("SELECT 1 FROM alert_delivery_log WHERE alert_queue_id=$1", [queued.id])).to.deep.equal([]);
    await reachThreshold(s, 1);
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["later"]);
  });

  it("uses the group again when it is repaired before delivery", async () => {
    const s = await scenario("repaired", {
      team: { emails: ["first"] },
      fallback: { emails: ["backup"] },
    });
    const [id] = s.groups[0].email_contact_ids;
    await setGroup(s, "team", { email_contact_ids: [] });
    await queue();
    expect(await alerts(s)).to.have.length(1);
    await setGroup(s, "team", { email_contact_ids: [id] });
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["first"]);
  });

  it("serves only the default group when the group is emptied before delivery", async () => {
    const s = await scenario("emptiedlate", {
      team: { emails: ["last"] },
      fallback: { emails: ["standby"] },
    });
    await queue();
    expect(await warnings(s)).to.deep.equal([]);
    await setGroup(s, "team", { email_contact_ids: [] });
    await deliver();
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["standby"]);
    const open = await warnings(s);
    expect(open.map((warning) => warning.dedupe_key)).to.deep.equal([
      "contact_group_unreachable:team",
    ]);
    expect(open[0].message).to.include("Everyone");
  });

  it("uses the reminder days of the default group once it takes over", async () => {
    const s = await scenario("reminderdays", {
      team: { emails: ["early"] },
      fallback: { emails: ["late"] },
    });
    await setGroup(s, "default", { thresholds: [1] });
    await queue();
    await setGroup(s, "team", { email_contact_ids: [] });
    await deliver();
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal([]);
    await reachThreshold(s, 1);
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["late"]);
  });

  it("sends one alert per asset, for its current threshold only", async () => {
    const s = await scenario("burst", {
      team: { emails: ["departed"] },
      fallback: { emails: ["office"] },
    });
    await setGroup(s, "team", { email_contact_ids: [] });
    await reachThreshold(s, 1);
    await TestUtils.execQuery(
      `WITH added AS (
         INSERT INTO tokens (user_id, created_by, workspace_id, name, type, category, expiration)
         SELECT user_id, created_by, workspace_id, name || '-' || n, type, category, expiration
           FROM tokens, generate_series(1, 24) n WHERE id = $1
         RETURNING id, workspace_id
       )
       INSERT INTO token_contact_groups (token_id, workspace_id, contact_group_id)
       SELECT id, workspace_id, 'team' FROM added`,
      [s.tokenId],
    );
    for (let i = 0; i < 2; i += 1) {
      await queue();
      await deliver();
    }
    expect(mailedTo(s)).to.deep.equal(Array(25).fill("office"));
    const queued = await rows(
      `SELECT q.threshold_days, q.status, COUNT(*)::int AS count
         FROM alert_queue q JOIN tokens t ON t.id = q.token_id
        WHERE t.workspace_id = $1 GROUP BY 1, 2`,
      [s.workspaceId],
    );
    expect(queued).to.deep.equal([
      { threshold_days: 1, status: "sent", count: 25 },
    ]);
  });

  it("uses the default group for WhatsApp contacts while WhatsApp is not configured", async () => {
    const s = await scenario("whatsapp", {
      team: { phones: ["+41790001122"] },
      fallback: { emails: ["mailbox"] },
    });
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["mailbox"]);
    const open = await warnings(s);
    expect(open).to.have.length(1);
    expect(open[0].message).to.include("WhatsApp sender and message template");
  });

  it("uses fallback thresholds when only the post-expiry WhatsApp template is set", async () => {
    const s = await scenario("missingtemplate", {
      team: { phones: ["+41790001124"] },
      fallback: { emails: ["backup"] },
    });
    await setGroup(s, "default", { thresholds: [1] });
    await queue({
      TWILIO_ACCOUNT_SID: "AC-test", TWILIO_AUTH_TOKEN: "fixture",
      TWILIO_WHATSAPP_FROM: "+41790001125",
      TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRES: "",
      TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRED: "HX-test",
    });
    expect(await alerts(s)).to.deep.equal([]);
    expect((await warnings(s))[0].message).to.include("message template");
  });

  const enforce = { RECIPIENT_VERIFICATION_MODE: "enforce" };
  const confirm = (contactId) =>
    TestUtils.execQuery(
      `INSERT INTO contact_channel_verifications
         (workspace_id, contact_id, channel, destination_normalized,
          destination_fingerprint, status, verified_at, consent_at)
       SELECT workspace_id, id, 'email', lower(details->>'email'), 'test',
              'verified', NOW(), NOW()
         FROM workspace_contacts WHERE id = $1`,
      [contactId],
    );

  it("sends nothing to a contact who has not confirmed", async () => {
    const s = await scenario("unconfirmed", {
      team: { emails: ["pending"] },
      fallback: { emails: ["confirmed", "stranger"] },
    });
    await confirm(s.groups[1].email_contact_ids[0]);
    await queue(enforce);
    await deliver(enforce);
    expect(mailedTo(s)).to.deep.equal(["confirmed"]);
    expect((await warnings(s))[0].message).to.include("have not confirmed");

    await confirm(s.groups[0].email_contact_ids[0]);
    await queue(enforce);
    await deliver(enforce);
    expect(mailedTo(s)).to.deep.equal(["confirmed"]);
    expect(await warnings(s)).to.deep.equal([]);
    await reachThreshold(s, 1);
    await queue(enforce);
    await deliver(enforce);
    expect(mailedTo(s)).to.deep.equal(["confirmed", "pending"]);
  });

  it("sends an alert that nobody received once the default group can receive it", async () => {
    const s = await scenario("released", {
      team: { emails: ["waiting"] },
      fallback: { emails: ["later"] },
    });
    const cycle = async () => {
      await queue(enforce);
      await deliver(enforce);
      return (await alerts(s)).map((alert) => alert.status);
    };
    const block = (metadata) =>
      TestUtils.execQuery(
        `UPDATE alert_queue SET status = 'blocked', error_message = 'SMTP 550',
                channels = '["email"]', metadata = $2 WHERE token_id = $1`,
        [s.tokenId, metadata],
      );
    expect(await cycle()).to.deep.equal(["blocked"]);
    const settled = await activity(s);
    await cycle();
    await cycle();
    expect(await activity(s)).to.deep.equal(settled);
    expect(mailedTo(s)).to.deep.equal([]);

    // A default group that fails afterwards gets no endless second chances.
    await confirm(s.groups[1].email_contact_ids[0]);
    const [{ metadata }] = await rows(
      "SELECT metadata FROM alert_queue WHERE token_id = $1",
      [s.tokenId],
    );
    await block({ ...metadata, default_group_retry: true });
    expect(await cycle()).to.deep.equal(["blocked"]);
    await block({ ...metadata });
    expect(await cycle()).to.deep.equal(["sent"]);
    expect(mailedTo(s)).to.deep.equal(["later"]);

    // Somebody has received it: not again, whatever its state says.
    await block({ ...metadata });
    expect(await cycle()).to.deep.equal(["blocked"]);
    expect(mailedTo(s)).to.deep.equal(["later"]);
  });

  it("shows the asset as blocked when the default group cannot alert either", async () => {
    const s = await scenario("nobody", {
      team: { emails: ["gone"] },
      fallback: { emails: ["alsogone"] },
    });
    await setGroup(s, "team", { email_contact_ids: [] });
    await setGroup(s, "default", { email_contact_ids: [] });
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal([]);
    const open = await warnings(s);
    expect(open.map((warning) => warning.dedupe_key)).to.deep.equal([
      "contact_group_unreachable:default",
      "contact_group_unreachable:team",
    ]);
    expect(open[0].message).to.include("no working fallback");
    expect(open[1].message).to.include("Nobody is alerted");
    // Later runs change nothing: no retry loop, no new warning.
    const settled = await activity(s);
    await queue();
    await deliver();
    await queue();
    await deliver();
    expect(await activity(s)).to.deep.equal(settled);
    const state = await eligibility(s);
    expect(state.status).to.equal("blocked");
    expect(state.unreachable_contact_group.reason).to.equal("no_recipient");
    const summary = await as(
      "get",
      `/api/v1/workspaces/${s.workspaceId}/control-center/alert-eligibility-summary`,
    ).expect(200);
    expect(summary.body.counts).to.deep.equal({
      outside_threshold: 0,
      due: 0,
      blocked: 1,
      suppressed: 0,
    });
  });

  it("excludes retired certificates from removal impact", async () => {
    const s = await scenario("retired", {
      team: { emails: ["operator"] },
      fallback: { emails: ["office"] },
    });
    await TestUtils.execQuery(
      "UPDATE tokens SET cert_lifecycle_status = 'revoked' WHERE id = $1", [s.tokenId],
    );
    const impact = await as("get", `/api/v1/workspaces/${s.workspaceId}/contact-groups/removal-impact`)
      .query({ contact_id: s.groups[0].email_contact_ids[0] }).expect(200);
    expect(impact.body.groups[0]).to.include({ id: "team", assets: 0 });
  });

  async function assignTeamAgent(s) {
    const credential = randomBytes(32).toString("hex");
    const agent = await TestUtils.execQuery(
      `INSERT INTO certops_agents
         (workspace_id, agent_id, agent_version, protocol_version,
          credential_prefix, credential_hash, downtime_alerts_enabled)
       VALUES ($1, $2, '1.0.0', '1.0.0', $3, $4, TRUE) RETURNING id`,
      [
        s.workspaceId,
        `agent-${randomUUID()}`,
        `ttagent_${credential.slice(0, 16)}`,
        credential,
      ],
    );
    await TestUtils.execQuery(
      `INSERT INTO certops_agent_contact_groups (workspace_id, agent_id, contact_group_id)
       VALUES ($1, $2, 'team')`,
      [s.workspaceId, agent.rows[0].id],
    );
    return agent;
  }

  it("keeps an empty group and both assignments when repairing another group", async () => {
    const s = await scenario("repair", {
      team: { emails: ["leaver"] },
      fallback: { emails: ["backup"] },
    });
    const agent = await assignTeamAgent(s);
    const settings = `/api/v1/workspaces/${s.workspaceId}/alert-settings`;
    const save = (groups) =>
      as("put", settings).send({ contact_groups: groups }).expect(200);
    const [team, fallback] = s.groups;
    team.thresholds = [14, 3];
    await save(s.groups);
    await as(
      "delete",
      `/api/v1/workspaces/${s.workspaceId}/contacts/${team.email_contact_ids[0]}`,
    ).expect(200);
    team.email_contact_ids = [];
    fallback.email_contact_ids.push(await contact(s.workspaceId, "second"));
    await save([team, fallback, { id: "new", name: "New empty group" }]);
    const saved = await as("get", settings).expect(200);
    const groups = saved.body.contact_groups;
    expect(groups.map((g) => g.id)).to.have.members(["team", "default"]);
    expect(groups.find((g) => g.id === "team").thresholds).to.deep.equal([14, 3]);
    const assignments = () =>
      rows(
        `SELECT contact_group_id FROM token_contact_groups
          WHERE workspace_id = $1 AND token_id = $2
          UNION ALL
         SELECT contact_group_id FROM certops_agent_contact_groups
          WHERE workspace_id = $1 AND agent_id = $3`,
        [s.workspaceId, s.tokenId, agent.rows[0].id],
      );
    expect(await assignments()).to.deep.equal([
      { contact_group_id: "team" },
      { contact_group_id: "team" },
    ]);
    await save([fallback]);
    expect(await assignments()).to.deep.equal([]);
  });

  it("chooses a group with a recipient after deleting the default", async () => {
    const s = await scenario("replace-default", {
      team: { emails: ["leaver"] },
      fallback: { emails: ["previous-default"] },
    });
    const settings = `/api/v1/workspaces/${s.workspaceId}/alert-settings`;
    const [team, previousDefault] = s.groups;
    const replacement = {
      id: "backup",
      name: "Backup",
      email_contact_ids: [await contact(s.workspaceId, "replacement")],
    };
    await as("put", settings)
      .send({ contact_groups: [team, previousDefault, replacement] })
      .expect(200);
    await as(
      "delete",
      `/api/v1/workspaces/${s.workspaceId}/contacts/${team.email_contact_ids[0]}`,
    ).expect(200);

    const before = (await as("get", settings).expect(200)).body;
    await as("put", settings)
      .send({
        default_contact_group_id: null,
        contact_groups: before.contact_groups.filter((g) => g.id !== previousDefault.id),
      })
      .expect(200);
    const after = (await as("get", settings).expect(200)).body;
    expect(after.default_contact_group_id).to.equal(replacement.id);
    expect(after.contact_groups.map((g) => g.id)).to.deep.equal([team.id, replacement.id]);

    await reachThreshold(s, 7);
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["replacement"]);
  });

  it("updates the default without replacing groups or their assignments", async () => {
    const s = await scenario("change-default", {
      team: { emails: ["operator"] },
      fallback: { emails: ["previous-default"] },
    });
    const settings = `/api/v1/workspaces/${s.workspaceId}/alert-settings`;
    const before = (await as("get", settings).expect(200)).body;
    await as("put", settings)
      .send({ default_contact_group_id: "team" })
      .expect(200);
    const after = (await as("get", settings).expect(200)).body;
    expect(after.default_contact_group_id).to.equal("team");
    expect(after.contact_groups).to.deep.equal(before.contact_groups);
    expect(
      await rows(
        "SELECT contact_group_id FROM token_contact_groups WHERE token_id = $1",
        [s.tokenId],
      ),
    ).to.deep.equal([{ contact_group_id: "team" }]);
  });

  it("warns when an agent loses email even if WhatsApp can reach the group", async () => {
    const s = await scenario("agentonly", {
      team: { emails: ["operator"], phones: ["+41790001123"] },
      fallback: { emails: ["office"] },
    });
    const operator = s.groups[0].email_contact_ids[0];
    await TestUtils.execQuery("DELETE FROM tokens WHERE id = $1", [s.tokenId]);
    const agent = await assignTeamAgent(s);
    const impact = await as(
      "get",
      `/api/v1/workspaces/${s.workspaceId}/contact-groups/removal-impact`,
    )
      .query({ contact_id: operator })
      .expect(200);
    expect(impact.body.groups).to.have.length(1);
    expect(impact.body.groups[0]).to.include({ id: "team", assets: 0, agents: 1 });

    await setGroup(s, "team", { email_contact_ids: [] });
    await queue({ WHATSAPP_DRY_RUN: "true" });
    let open = await warnings(s);
    expect(open).to.have.length(1);
    expect(open[0].message).to.include("Agents cannot use WhatsApp");
    expect(open[0].message).to.match(/^Alerts go to the default contact group, Everyone\./);

    // The saved default was deleted: nobody can take over.
    await TestUtils.execQuery(
      "UPDATE workspace_settings SET default_contact_group_id = 'removed' WHERE workspace_id = $1",
      [s.workspaceId],
    );
    await queue();
    open = await warnings(s);
    expect(open).to.have.length(1);
    expect(open[0].message).to.include("the workspace has no default contact group");

    // Even without downtime alerts, new certificates still use the agent's groups.
    await TestUtils.execQuery(
      "UPDATE certops_agents SET downtime_alerts_enabled = FALSE WHERE id = $1",
      [agent.rows[0].id],
    );
    await setGroup(s, "team", { email_contact_ids: [operator], whatsapp_contact_ids: [] });
    const discoveryImpact = await as(
      "get", `/api/v1/workspaces/${s.workspaceId}/contact-groups/removal-impact`,
    ).query({ contact_id: operator }).expect(200);
    expect(discoveryImpact.body.groups[0]).to.include({ id: "team", agents: 1 });
    await setGroup(s, "team", { email_contact_ids: [] });
    await queue();
    expect(await warnings(s)).to.have.length(1);

    await TestUtils.execQuery(
      "DELETE FROM certops_agent_contact_groups WHERE agent_id = $1",
      [agent.rows[0].id],
    );
    await queue();
    expect(await warnings(s)).to.deep.equal([]);
  });

  it("keeps a failing webhook or mail server on normal retries", async () => {
    const hook = await scenario("hookdown", {
      team: { webhooks: ["pager"] },
      fallback: { emails: ["idle"] },
      webhooks: ["pager"],
    });
    const mail = await scenario("maildown", {
      team: { emails: ["owner"] },
      fallback: { emails: ["bystander"] },
    });
    hookStatus = 503;
    await queue();
    await deliver({ SMTP_PORT: "1" });
    hookStatus = 200;
    for (const s of [hook, mail]) {
      expect(mailedTo(s)).to.deep.equal([]);
      expect(await warnings(s)).to.deep.equal([]);
      expect((await alerts(s))[0].status).to.not.equal("sent");
    }
    expect(hookedTo(hook)).to.include("pager");
    await TestUtils.execQuery(
      `UPDATE alert_queue SET next_attempt_at = NOW() - interval '1 minute'
        WHERE token_id = ANY($1::int[])`,
      [[hook.tokenId, mail.tokenId]],
    );
    await deliver();
    expect(mailedTo(mail)).to.deep.equal(["owner"]);
    expect(mailedTo(hook)).to.deep.equal([]);
  });

  it("respects switched-off email alerts and uses the default webhook", async () => {
    const s = await scenario("emailoff", {
      team: { emails: ["quiet"] },
      fallback: { emails: ["quietdefault"], webhooks: ["bridge"] },
      webhooks: ["bridge"],
      emailOff: true,
    });
    const impact = await as(
      "get",
      `/api/v1/workspaces/${s.workspaceId}/contact-groups/removal-impact`,
    )
      .query({ webhook_name: "bridge" })
      .expect(200);
    expect(impact.body).to.deep.equal({
      groups: [
        {
          id: "default",
          name: "Everyone",
          is_default: true,
          assets: 1,
          agents: 0,
          distributions: 0,
        },
      ],
      default_group: null,
    });
    await queue();
    await deliver();
    expect(hookedTo(s)).to.deep.equal(["bridge"]);
    expect(mailedTo(s)).to.deep.equal([]);
    // Switching email alerts off is a choice, not something to repair.
    expect(await warnings(s)).to.deep.equal([]);

    // The digest has its own email setting: no new email to the default group.
    await setGroup(s, "team", { weekly_digest_email: true });
    await setGroup(s, "default", { weekly_digest_email: true });
    await runDigestToday(s);
    expect(mailedTo(s)).to.not.include("quietdefault");
  });

  it("sends nothing and says why when only email could be used and it is off", async () => {
    const s = await scenario("emailoffall", {
      team: { emails: ["mutedteam"] },
      fallback: { emails: ["muteddefault"] },
      emailOff: true,
    });
    await queue();
    await deliver();
    expect(mailedTo(s)).to.deep.equal([]);
    expect(await warnings(s)).to.deep.equal([]);
    const state = await eligibility(s);
    expect(state.status).to.equal("suppressed");
    expect(state.unreachable_contact_group.reason).to.equal("email_disabled");
  });

  it("sends endpoint alerts and the weekly digest to the default group too", async () => {
    const s = await scenario("probe", {
      team: { emails: ["probeteam"] },
      fallback: { emails: ["probedefault"] },
    });
    await setGroup(s, "team", { email_contact_ids: [], weekly_digest_email: true });
    await setGroup(s, "default", { weekly_digest_email: true });
    await runDigestToday(s);
    expect(mailedTo(s)).to.deep.equal(["probedefault"]);

    await reachThreshold(s, 200);
    const [monitor] = await rows(
      `INSERT INTO domain_monitors
         (workspace_id, url, token_id, health_check_enabled, check_interval,
          last_health_status, consecutive_failures, alert_after_failures, created_by)
       VALUES ($1, 'https://127.0.0.1:1/', $2, TRUE, 'daily', 'healthy', 0, 1, $3)
       RETURNING id`,
      [s.workspaceId, s.tokenId, user.id],
    );
    await run("src/endpoint-check-worker.js");
    const [down] = await rows(
      "SELECT channels FROM alert_queue WHERE alert_key LIKE $1",
      [`endpoint_health:${monitor.id}:down%`],
    );
    expect(down?.channels).to.deep.equal(["email"]);
    await deliver();
    expect(mailedTo(s)).to.deep.equal(["probedefault", "probedefault"]);
  });

  it("refuses the removal check without exactly one contact or webhook", async () => {
    const workspaceId = await TestUtils.ensureDedicatedTestWorkspace(
      user.cookie,
      `Unreachable query ${unique}`,
    );
    const url = `/api/v1/workspaces/${workspaceId}/contact-groups/removal-impact`;
    await as("get", url).expect(400);
    await as("get", url)
      .query({ contact_id: randomUUID(), webhook_name: "x" })
      .expect(400);
    await request(BASE).get(url).query({ webhook_name: "x" }).expect(401);
  });
});
