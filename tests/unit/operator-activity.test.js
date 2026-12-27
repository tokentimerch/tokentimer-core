"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { requireOperatorConnection } = require("../../apps/api/middleware/operator-connection-auth");
const { pool } = require("../../apps/api/db/database");
const { logger } = require("../../apps/api/utils/logger");
const { READ_TOOL_BY_ROUTE, recordRead, recordSuccessfulRead } = require("../../apps/api/services/operator/activity");
const catalog = require("../../packages/contracts/mcp/mcp-tool-catalog.json");

const CREDENTIAL = `ttopc_${"0123456789abcdef"}_${"a".repeat(64)}`;
const ACCESS = `ttopm_${"0123456789abcdef"}_${"a".repeat(64)}`;

function response(statusCode = 200) {
  const sent = [];
  return {
    sent,
    statusCode,
    json(body) {
      sent.push(body);
      return this;
    },
  };
}

describe("operator read activity", () => {
  for (const late of ["client", "error"]) {
    it(`bounds the pool wait and handles a late ${late} without running a query`, async (t) => {
      t.mock.timers.enable({ apis: ["setTimeout"] });
      const pending = Promise.withResolvers();
      const errors = [];
      const release = t.mock.fn();
      const query = t.mock.fn();
      t.mock.method(pool, "connect", () => pending.promise);
      t.mock.method(logger, "error", (message, fields) => errors.push({ message, fields }));

      const result = recordRead({ operator: { connectionId: "id" }, route: "/api/v1/operator/whoami" });
      t.mock.timers.tick(250);
      const completed = await Promise.race([
        result.then(() => true),
        new Promise((resolve) => setImmediate(resolve, false)),
      ]);
      assert.equal(completed, true, "the read should finish when the pool deadline expires");
      assert.deepEqual(errors, [{
        message: "Operator activity audit write failed",
        fields: { action: "OPERATOR_READ_ACTIVITY", code: "AUDIT_POOL_TIMEOUT" },
      }]);

      if (late === "client") pending.resolve({ release, query });
      else pending.reject(new Error("pool connection failed"));
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(query.mock.callCount(), 0);
      assert.equal(release.mock.callCount(), late === "client" ? 1 : 0);
      assert.equal(errors.length, 1);
    });
  }

  it("names every implemented read route after its catalog tool", () => {
    const template = (route) => route.replace(/^GET /, "").replace(/\{(\w+)\}/g, ":$1").split("?")[0];
    const expected = catalog.tools
      .filter((tool) => tool.routeStatus === "implemented" && tool.route.startsWith("GET "))
      .map((tool) => [template(tool.route), tool.name]);
    assert.deepEqual(Object.entries(READ_TOOL_BY_ROUTE).sort(), expected.sort());
  });

  it("names every GET route the operator routers guard", () => {
    const routes = [require("../../apps/api/routes/operator"), require("../../apps/api/routes/operatorInventory")]
      .flatMap((router) => router.stack)
      .filter((layer) => layer.route?.methods.get && layer.route.path.startsWith("/api/v1/operator/"))
      .map((layer) => layer.route.path);
    assert.deepEqual([...new Set(routes)].sort(), Object.keys(READ_TOOL_BY_ROUTE).sort());
  });

  it("records after a successful answer is produced and before it is sent", async () => {
    const order = [];
    const res = response();
    const json = res.json;
    res.json = function trace(body) { order.push("sent"); return json.call(this, body); };
    recordSuccessfulRead({ req: { route: { path: "/api/v1/operator/whoami" } }, res, next: assert.fail, operator: { connectionId: "c" }, transport: "oauth", record: async (entry) => { order.push(entry.route); } });
    await res.json({ ok: true });
    assert.deepEqual(order, ["/api/v1/operator/whoami", "sent"]);
    assert.deepEqual(res.sent, [{ ok: true }]);
  });

  it("does not record a refused, invalid, missing or failed read", async () => {
    for (const statusCode of [400, 403, 404, 500]) {
      const res = response(statusCode);
      recordSuccessfulRead({ req: {}, res, next: assert.fail, operator: {}, transport: "oauth", record: assert.fail });
      await res.json({ error: "no" });
      assert.deepEqual(res.sent, [{ error: "no" }]);
    }
  });

  it("is applied by the shared guard to reads only, with the credential family as transport", async () => {
    const seen = [];
    const guard = requireOperatorConnection({
      scope: "mcp:tokens:read",
      authenticateCredential: async () => ({
        valid: true,
        connection: { id: "connection", userId: 7, workspaceId: "workspace", scopes: ["mcp:tokens:read"] },
        authority: { scopes: ["mcp:tokens:read"], role: "viewer" },
      }),
      recordUse: async () => {},
      recordSuccessfulRead: ({ operator, transport }) => seen.push([operator.connectionId, operator.userId, operator.workspaceId, transport]),
    });
    for (const [method, raw] of [["GET", CREDENTIAL], ["GET", ACCESS], ["HEAD", CREDENTIAL], ["POST", CREDENTIAL], ["POST", ACCESS]]) {
      const headers = { authorization: `Bearer ${raw}` };
      let passed = false;
      await guard({ method, originalUrl: "/api/v1/operator/tokens", headers, get: (name) => headers[name.toLowerCase()] }, response(), (error) => { passed = !error; });
      assert.ok(passed, `${method} ${raw.slice(0, 6)}`);
    }
    assert.deepEqual(seen, [["connection", 7, "workspace", "connection_credential"], ["connection", 7, "workspace", "oauth"], ["connection", 7, "workspace", "connection_credential"]]);
  });
});
