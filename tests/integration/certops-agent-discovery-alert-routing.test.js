"use strict";

const { createHash, randomUUID } = require("node:crypto");
const http = require("node:http");
const net = require("node:net");
const { loadRootEnv } = require("../../scripts/load-root-env");

loadRootEnv();

const { expect, request, TestEnvironment, TestUtils } = require("./setup");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";
const DAY_MS = 86400000;

/**
 * From agent configuration to the recipients of an expiry alert, through the
 * public routes and the real workers. Mail and webhooks stay in local servers.
 */
describe("Alert routing of agent-discovered certificates", function () {
  this.timeout(180000);

  let smtp, hooks, admin, manager, viewer, team, otherTeam;
  const received = [];
  const hookCalls = [];
  const unique = randomUUID().slice(0, 8);
  const address = (name) => `${name}-${unique}@example.test`;

  function startSmtp() {
    return new Promise((resolve) => {
      const server = net.createServer((socket) => {
        let buffer = "", inData = false, recipients = [];
        socket.on("error", () => {});
        socket.write("220 localhost\r\n");
        socket.on("data", (chunk) => {
          buffer += chunk;
          let end;
          while ((end = buffer.indexOf("\r\n")) >= 0) {
            const line = buffer.slice(0, end);
            buffer = buffer.slice(end + 2);
            if (inData) {
              if (line !== ".") continue;
              inData = false;
              received.push(...recipients);
              recipients = [];
              socket.write("250 accepted\r\n");
            } else if (/^DATA/i.test(line)) {
              inData = true;
              socket.write("354 send\r\n");
            } else if (/^QUIT/i.test(line)) {
              socket.end("221 bye\r\n");
            } else {
              if (/^RCPT TO/i.test(line)) recipients.push(line.match(/<([^>]+)>/)[1]);
              socket.write("250 ok\r\n");
            }
          }
        });
      });
      server.listen(0, "127.0.0.1", () => resolve(server));
    });
  }

  function startHooks() {
    return new Promise((resolve) => {
      const server = http.createServer((req, res) => {
        req.resume().on("end", () => {
          hookCalls.push(req.url);
          res.end("ok");
        });
      });
      server.listen(0, "127.0.0.1", () => resolve(server));
    });
  }

  const as = (user, method, path) => request(BASE)[method](path).set("Cookie", user.cookie);
  const agentMessage = (route, token, message) => request(BASE)
    .post(`/api/v1/certops/agent/${route}`)
    .set("Authorization", `Bearer ${token}`)
    .send({ schemaVersion: 1, protocolVersion: "1.0.0", sentAt: new Date().toISOString(), ...message });

  async function createTeam(label, groupNames) {
    const workspaceId = await TestUtils.ensureDedicatedTestWorkspace(admin.cookie, label);
    const groups = [];
    for (const name of groupNames) {
      const contact = await as(admin, "post", `/api/v1/workspaces/${workspaceId}/contacts`)
        .send({ first_name: name, last_name: "On call", details: { email: address(name) } })
        .expect(201);
      groups.push({ id: name, name, email_contact_ids: [String(contact.body.id)] });
    }
    await as(admin, "put", `/api/v1/workspaces/${workspaceId}/alert-settings`)
      .send({
        contact_groups: groups, default_contact_group_id: groupNames.at(-1), alert_thresholds: [30, 14, 7, 1, 0],
        delivery_window_start: "00:00", delivery_window_end: "23:59", delivery_window_tz: "UTC",
      })
      .expect(200);
    return { workspaceId, certops: `/api/v1/workspaces/${workspaceId}/certops` };
  }

  async function registerAgent(user, { certops }, settings) {
    const bootstrap = await as(user, "post", `${certops}/agent-bootstrap-tokens`)
      .send({ name: "Discovery host", expiresAt: new Date(Date.now() + 600000).toISOString(), ...settings })
      .expect(201);
    const agentId = `discovery-${randomUUID()}`;
    const registration = await agentMessage("register", bootstrap.body.plaintextToken, {
      messageType: "register", agentId,
      body: {
        bootstrapTokenId: bootstrap.body.token.id, registrationId: randomUUID(), hostname: "linux.example.test",
        platform: "linux", agentVersion: "0.23.0", declaredCapabilities: [],
      },
    }).expect(201);
    const fleet = await as(user, "get", `${certops}/agents`).expect(200);
    return { agentId, credential: registration.body.credential, row: fleet.body.items.find((item) => item.agentId === agentId) };
  }

  function observation(name, extra = []) {
    return {
      evidenceId: randomUUID(), eventType: "certificate.observed", observedAt: new Date().toISOString(),
      fingerprintSha256: createHash("sha256").update(`${name}-${unique}`).digest("hex"),
      metadata: [
        { name: "filePath", value: `/etc/ssl/${name}.pem` }, { name: "targetHost", value: "linux.example.test" },
        { name: "subject", value: `CN=${name}-${unique}.example.test` },
        { name: "notAfter", value: new Date(Date.now() + 7 * DAY_MS).toISOString() },
        ...extra,
      ],
    };
  }
  const report = (agent, items, envelope = {}) => agentMessage("jobs/results", agent.credential, {
    messageType: "evidence", agentId: agent.agentId, body: { jobId: null, evidenceItems: items }, ...envelope,
  });
  async function tokenNamed(user, { workspaceId }, name) {
    const { rows } = await TestUtils.execQuery("SELECT id FROM tokens WHERE workspace_id=$1 AND name LIKE $2",
      [workspaceId, `${name}-${unique}%`]);
    expect(rows, name).to.have.length(1);
    return (await as(user, "get", `/api/tokens/${rows[0].id}`).expect(200)).body;
  }
  async function runWorkers() {
    const env = {
      ...process.env, NODE_ENV: "development", SMTP_HOST: "127.0.0.1", SMTP_PORT: String(smtp.address().port), SMTP_USER: "test@example.test",
      SMTP_PASS: "local-test-only", SMTP_SECURE: "false", SMTP_REQUIRE_TLS: "false", FROM_EMAIL: "noreply@example.test",
      RECIPIENT_VERIFICATION_MODE: "off", WEBHOOK_ALLOW_PRIVATE_IPS: "true", HTTP_PROXY: "", HTTPS_PROXY: "",
    };
    for (const script of ["src/queue-manager.js", "src/delivery-worker.js"]) {
      await TestUtils.runNode("node", [script], "apps/worker", env, { timeoutMs: 60000 });
    }
  }
  const mailFor = (names) => received.filter((to) => names.map(address).includes(to)).sort();

  before(async function () {
    await TestEnvironment.setup();
    [smtp, hooks] = [await startSmtp(), await startHooks()];
    [admin, manager, viewer] = [
      await TestUtils.createAuthenticatedUser(), await TestUtils.createAuthenticatedUser(), await TestUtils.createAuthenticatedUser(),
    ];
    team = await createTeam("Discovery routing", ["linux-team", "web-team", "workspace-default"]);
    otherTeam = await createTeam("Other discovery routing", ["other-team", "other-default"]);
    for (const [user, role] of [[manager, "workspace_manager"], [viewer, "viewer"]]) {
      await TestUtils.execQuery(`INSERT INTO workspace_memberships(user_id,workspace_id,role,invited_by) VALUES($1,$2,$3,$4)`,
        [user.id, team.workspaceId, role, admin.id]);
    }
  });
  after(async () => {
    for (const server of [smtp, hooks].filter(Boolean)) await new Promise((resolve) => server.close(resolve));
    for (const user of [viewer, manager, admin].filter(Boolean)) await TestUtils.cleanupTestUser(user.email, user.cookie);
  });

  it("lets managers and admins, but not viewers, choose the groups of an agent", async () => {
    const agent = await registerAgent(manager, team, { downtimeAlertsEnabled: false, contactGroupIds: ["linux-team"] });
    expect(agent.row).to.deep.include({ downtimeAlertsEnabled: false, contactGroupIds: ["linux-team"] });
    const settings = `${team.certops}/agents/${agent.row.id}/alert-settings`;
    await as(viewer, "patch", settings).send({ contactGroupIds: [] }).expect(403);
    await as(viewer, "post", `${team.certops}/agent-bootstrap-tokens`)
      .send({ name: "Viewer", expiresAt: new Date(Date.now() + 600000).toISOString() }).expect(403);
    await as(manager, "patch", settings).send({ contactGroupIds: ["other-team"] }).expect(400);
    for (const user of [manager, admin]) {
      const saved = await as(user, "patch", settings).send({ contactGroupIds: ["web-team", "linux-team"] }).expect(200);
      expect(saved.body.agent.contactGroupIds).to.deep.equal(["linux-team", "web-team"]);
    }
  });

  it("alerts the agent's groups once, and the workspace default when the agent has none", async () => {
    const routed = await registerAgent(manager, team, { contactGroupIds: ["web-team", "linux-team"] });
    const unrouted = await registerAgent(manager, team, {});
    const other = await registerAgent(admin, otherTeam, { contactGroupIds: ["other-team"] });
    await report(routed, [observation("routed")]).expect(200);
    await report(unrouted, [observation("unrouted")]).expect(200);
    await report(other, [observation("other")]).expect(200);

    const token = await tokenNamed(manager, team, "routed");
    expect(token.contact_group_ids).to.deep.equal(["linux-team", "web-team"]);
    expect(token.contact_group_id).to.equal("linux-team");
    expect((await tokenNamed(manager, team, "unrouted")).contact_group_ids).to.deep.equal([]);

    await runWorkers();
    const names = ["linux-team", "web-team", "workspace-default", "other-team", "other-default"];
    const expected = ["linux-team", "web-team", "workspace-default", "other-team"].map(address).sort();
    expect(mailFor(names)).to.deep.equal(expected);

    // Later group changes and rediscovery neither reroute nor repeat the alert.
    await as(manager, "patch", `${team.certops}/agents/${routed.row.id}/alert-settings`)
      .send({ contactGroupIds: ["workspace-default"] }).expect(200);
    await report(routed, [observation("routed")]).expect(200);
    await runWorkers();
    expect((await tokenNamed(manager, team, "routed")).contact_group_ids).to.deep.equal(["linux-team", "web-team"]);
    expect(mailFor(names)).to.deep.equal(expected);
  });

  it("alerts the workspace default when no group of the agent has a recipient left", async () => {
    const names = ["leaver", "remaining", "kept-hook", "removed-hook", "recipients-default"];
    const recipients = await createTeam("Discovery recipients", names);
    const settings = `/api/v1/workspaces/${recipients.workspaceId}/alert-settings`;
    const { contact_groups: saved } = (await as(admin, "get", settings).expect(200)).body;
    const group = (id) => saved.find((item) => item.id === id);
    const hookGroups = ["kept-hook", "removed-hook"].map((id) => ({ id, name: id, webhook_names: [id] }));
    const url = (id) => `http://127.0.0.1:${hooks.address().port}/${id}-${unique}`;
    const webhooks = hookGroups.map(({ id }) => ({ name: id, kind: "generic", url: url(id) }));
    // The API does not accept a webhook on this computer, only the test worker does.
    const saveWebhooks = (list) => TestUtils.execQuery("UPDATE workspace_settings SET webhook_urls=$2::jsonb WHERE workspace_id=$1",
      [recipients.workspaceId, JSON.stringify(list)]);
    await saveWebhooks(webhooks);
    await as(admin, "put", settings).send({
      contact_groups: [group("leaver"), group("remaining"), ...hookGroups, group("recipients-default")],
      default_contact_group_id: "recipients-default",
    }).expect(200);

    const agents = {};
    for (const [name, contactGroupIds] of Object.entries({
      "no-contact": ["leaver"], "no-webhook": ["removed-hook"], "one-left": ["leaver", "remaining"], "webhook": ["kept-hook"],
    })) agents[name] = await registerAgent(admin, recipients, { contactGroupIds });
    await as(admin, "delete", `/api/v1/workspaces/${recipients.workspaceId}/contacts/${group("leaver").email_contact_ids[0]}`).expect(200);
    await saveWebhooks(webhooks.slice(0, 1));

    for (const [name, agent] of Object.entries(agents)) await report(agent, [observation(name)]).expect(200);
    const routed = {};
    for (const name of Object.keys(agents)) routed[name] = (await tokenNamed(admin, recipients, name)).contact_group_ids;
    expect(routed).to.deep.equal({ "no-contact": [], "no-webhook": [], "one-left": ["remaining"], webhook: ["kept-hook"] });
    await runWorkers();
    expect(mailFor(names)).to.deep.equal(["recipients-default", "recipients-default", "remaining"].map(address));
    expect(hookCalls).to.deep.equal([new URL(url("kept-hook")).pathname]);
  });

  it("keeps the agent's group while an operator has turned e-mail alerts off", async () => {
    const names = ["paused-team", "paused-default"];
    const paused = await createTeam("Discovery paused", names);
    const settings = `/api/v1/workspaces/${paused.workspaceId}/alert-settings`;
    await as(admin, "put", settings).send({ email_alerts_enabled: false }).expect(200);
    const agent = await registerAgent(admin, paused, { contactGroupIds: ["paused-team"] });
    await report(agent, [observation("paused")]).expect(200);
    expect((await tokenNamed(admin, paused, "paused")).contact_group_ids).to.deep.equal(["paused-team"]);
    await runWorkers();
    expect(mailFor(names)).to.deep.equal([]);
    await as(admin, "put", settings).send({ email_alerts_enabled: true }).expect(200);
    await runWorkers();
    expect(mailFor(names)).to.deep.equal([address("paused-team")]);
  });

  it("does not let an agent choose its groups or report for another agent or workspace", async () => {
    const agent = await registerAgent(manager, team, { contactGroupIds: ["linux-team"] });
    const other = await registerAgent(admin, otherTeam, { contactGroupIds: ["other-team"] });
    const forged = [
      { name: "contactGroupIds", value: "web-team" }, { name: "contact_group_id", value: "web-team" },
      { name: "agentId", value: other.agentId }, { name: "workspaceId", value: otherTeam.workspaceId },
    ];
    await report(agent, [observation("forged", forged)]).expect(200);
    expect((await tokenNamed(manager, team, "forged")).contact_group_ids).to.deep.equal(["linux-team"]);

    // The credential, not the envelope, identifies the agent and its workspace.
    const foreignAgent = await report(agent, [observation("foreign-agent")], { agentId: other.agentId });
    const foreignWorkspace = await report(agent, [observation("foreign-workspace")], { workspaceId: otherTeam.workspaceId });
    for (const response of [foreignAgent, foreignWorkspace]) expect(response.status).to.equal(200);
    for (const name of ["foreign-agent", "foreign-workspace"]) {
      expect((await tokenNamed(manager, team, name)).contact_group_ids).to.deep.equal(["linux-team"]);
    }
    const { rows } = await TestUtils.execQuery("SELECT name FROM tokens WHERE workspace_id=$1 AND name NOT LIKE 'other-%'",
      [otherTeam.workspaceId]);
    expect(rows).to.deep.equal([]);
    await report(agent, [{ ...observation("extra-field"), contactGroupIds: ["web-team"] }]).expect(400);
    await report({ ...agent, credential: `${agent.credential}x` }, [observation("bad-credential")]).expect(401);
  });
});
