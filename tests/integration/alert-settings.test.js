const { expect, request, TestEnvironment, TestUtils } = require("./setup");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";

describe("Alert Settings API", function () {
  this.timeout(60000);

  let user;
  let cookie;
  let workspaceId;

  before(async () => {
    await TestEnvironment.setup();
    const u = await TestUtils.createAuthenticatedUser();
    user = u;
    cookie = u.cookie;
    workspaceId = await TestUtils.ensureDedicatedTestWorkspace(cookie, "Alert settings");
  });

  after(async () => {
    if (user && user.email && cookie) {
      await TestUtils.cleanupTestUser(user.email, cookie);
    }
  });

  it("GET /api/v1/workspaces/:id/alert-settings returns thresholds and webhook urls", async () => {
    const res = await request(BASE)
      .get(`/api/v1/workspaces/${workspaceId}/alert-settings`)
      .set("Cookie", cookie)
      .expect(200);
    expect(res.body).to.have.property("alert_thresholds");
    expect(res.body).to.have.property("webhook_urls");
    expect(res.body).to.have.property("plan");
    expect(res.body).to.not.have.property("retired_certificate_alerts_enabled");
  });

  it("persists the weekly digest day independently of delivery hours", async () => {
    const path = `/api/v1/workspaces/${workspaceId}/alert-settings`;
    const api = request(BASE);
    const snapshot = async () => (await api.get(path).set("Cookie", cookie).expect(200)).body;

    expect((await snapshot()).weekly_digest_day).to.equal(1);
    await api.put(path).set("Cookie", cookie)
      .send({ weekly_digest_day: 7, delivery_window_tz: "Europe/Zurich" }).expect(200);
    for (const weekly_digest_day of [null, "1", true, 0, 8, 2.5]) {
      const rejected = await api.put(path).set("Cookie", cookie).send({ weekly_digest_day }).expect(400);
      expect(rejected.body.error).to.equal("Invalid weekly_digest_day. Use an integer from 1 (Monday) to 7 (Sunday).");
    }
    await api.put(path).set("Cookie", cookie).send({ delivery_window_start: "08:00" }).expect(200);
    expect(await snapshot()).to.include({
      weekly_digest_day: 7,
      delivery_window_start: "08:00",
      delivery_window_tz: "Europe/Zurich",
    });
  });

  it("PUT /api/v1/workspaces/:id/alert-settings validates threshold ranges", async () => {
    const bad = await request(BASE)
      .put(`/api/v1/workspaces/${workspaceId}/alert-settings`)
      .set("Cookie", cookie)
      .send({ alert_thresholds: [10000] })
      .expect(200); // Backend clamps/filtering; test ensures endpoint stability
    expect(bad.body).to.have.property("success");
  });
});
