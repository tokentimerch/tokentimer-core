"use strict";

const { createMcpHandler } = require("@modelcontextprotocol/server");
const { toNodeHandler } = require("@modelcontextprotocol/node");
const { createServerFactory } = require("./server");

// The request that opens a connection in each protocol era. The 2026-07-28
// revision has no initialize request; clients negotiate with server/discover.
const HANDSHAKES = Object.freeze({
  initialize: "initialize",
  "server/discover": "server_discover",
});

function handshakeRequest(body) {
  const message = Array.isArray(body) && body.length === 1 ? body[0] : body;
  if (!message || typeof message !== "object") return null;
  return Object.hasOwn(HANDSHAKES, message.method) ? message : null;
}

// JSON-RPC reports failures inside HTTP 200, so the status alone proves
// nothing. The answer is one JSON object, or the same object as an SSE event.
function answersWithResult(text, id) {
  const payloads = [text, ...text.split(/\r?\n/).filter((line) => line.startsWith("data:")).map((line) => line.slice(5))];
  return payloads.some((payload) => {
    try {
      const message = JSON.parse(payload);
      return message?.id === id && message.result !== null && typeof message.result === "object";
    } catch (_error) {
      return false;
    }
  });
}

// Calls onInitialized once the server has actually accepted a handshake. Only
// handshake answers are buffered; they are small and end immediately.
function observeHandshakes(handler, onInitialized) {
  return {
    ...handler,
    async fetch(request, options) {
      const response = await handler.fetch(request, options);
      const message = handshakeRequest(options?.parsedBody);
      if (!message || !response.ok) return response;
      const text = await response.text();
      if (answersWithResult(text, message.id)) {
        await onInitialized({ authInfo: options.authInfo, handshake: HANDSHAKES[message.method] });
      }
      return new Response(text || null, { status: response.status, headers: response.headers });
    },
  };
}

function createRemoteHandler({ onInitialized } = {}) {
  const handler = createMcpHandler(({ authInfo }) => {
    if (!authInfo?.token || !authInfo.extra?.apiOrigin) throw new Error("Verified MCP authority is required");
    const config = {
      origin: authInfo.extra.apiOrigin,
      basePath: "",
      authorizationHeader: () => `Bearer ${authInfo.token}`,
      requestHeaders: authInfo.extra.forwardingHeaders,
      requestTimeoutMs: 30000,
      maxResponseBytes: 2 * 1024 * 1024,
      operatorScopes: authInfo.extra.operatorScopes,
      enableWrites: authInfo.extra.operatorScopes.some((scope) => ["mcp:renew:request", "mcp:issue:request", "mcp:inventory:import", "mcp:inventory:update", "mcp:contacts:create", "mcp:webhooks:create", "mcp:groups:create", "mcp:members:invite"].includes(scope)),
    };
    return createServerFactory(config)();
  }, { responseMode: "json" });
  return toNodeHandler(onInitialized ? observeHandshakes(handler, onInitialized) : handler);
}

module.exports = { createRemoteHandler };
