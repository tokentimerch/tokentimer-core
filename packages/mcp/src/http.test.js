"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createRemoteHandler } = require("./http");

const params = { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "client", version: "1.0.0" } };
const initialize = { jsonrpc: "2.0", id: 1, method: "initialize", params };

async function exchange(body, onInitialized) {
  const handler = createRemoteHandler({ onInitialized });
  const server = http.createServer((req, res) => {
    req.auth = { token: "synthetic", clientId: "client", scopes: [], extra: { apiOrigin: "http://127.0.0.1:1", operatorScopes: [], forwardingHeaders: {} } };
    handler(req, res, body).catch(() => res.destroy());
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify(body) });
    return { status: response.status, type: response.headers.get("content-type"), text: await response.text() };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe("remote handshake observation", () => {
  it("reports an accepted handshake once and leaves the answer unchanged", async () => {
    for (const body of [initialize, [initialize]]) {
      const seen = [];
      const observed = await exchange(body, ({ authInfo, handshake }) => seen.push([authInfo.clientId, handshake]));
      assert.deepEqual(seen, [["client", "initialize"]]);
      assert.deepEqual(observed, await exchange(body), "same status, type and body as without an observer");
      assert.match(observed.text, /"protocolVersion":"2025-06-18"/);
    }
  });

  it("reports nothing for refused handshakes and other messages", async () => {
    const seen = [];
    for (const body of [
      { ...initialize, params: {} },
      { ...initialize, id: undefined },
      { ...initialize, jsonrpc: "1.0" },
      { ...initialize, method: "constructor" },
      [initialize, { ...initialize, id: 2 }],
      { jsonrpc: "2.0", id: 1, method: "server/discover" },
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      null,
    ]) {
      await exchange(body, () => seen.push(body));
    }
    assert.deepEqual(seen, []);
  });
});
