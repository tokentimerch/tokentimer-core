"use strict";

// Loopback stand-in for the control plane during the bundled Windows agent
// acceptance test. It covers registration, heartbeat and discovery evidence
// only: compatibility with the real API is tested by the canonical-root lane.
// Runs with the packaged node.exe, so it uses built-in modules only.
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");

const PREFIX = "/api/v1/certops/agent/";
const STATUS_PATH = "/acceptance/status";
const MAX_BODY_BYTES = 1024 * 1024;

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let length = 0;
    request.on("data", (chunk) => {
      length += chunk.length;
      if (length > MAX_BODY_BYTES) request.destroy(new Error("request body is too large"));
      else chunks.push(chunk);
    });
    request.on("error", reject);
    request.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        resolve(null);
      }
    });
  });
}

function createControlPlane({ bootstrapToken }) {
  if (!/^ttboot_[A-Za-z0-9_-]{16,}$/.test(bootstrapToken || "")) {
    throw new Error("a bootstrap token is required");
  }
  const state = {
    registrations: 0,
    rejected: 0,
    heartbeats: 0,
    agentId: null,
    agentVersion: null,
    nodeVersion: null,
    observedFingerprints: [],
  };
  let credential = null;

  function handle(path, token, message) {
    const body = message?.body;
    if (path === "register") {
      // A bootstrap token is single-use, so a repair that registers again fails here.
      if (credential !== null || token !== bootstrapToken || message?.messageType !== "register" || !body) return [401, { error: "refused" }];
      credential = `ttagent_acceptance_${crypto.randomBytes(24).toString("hex")}`;
      state.registrations += 1;
      state.agentId = message.agentId;
      state.agentVersion = body.agentVersion;
      state.nodeVersion = body.nodeVersion;
      return [201, { agentId: message.agentId, credential, protocolVersion: message.protocolVersion }];
    }
    if (credential === null || token !== credential || message?.agentId !== state.agentId) return [401, { error: "refused" }];
    if (path === "heartbeat" && message.messageType === "heartbeat") {
      state.heartbeats += 1;
      return [200, { ok: true }];
    }
    if (path === "jobs/claim") return [200, { jobs: [] }];
    if (path === "jobs/results") {
      for (const item of body?.evidenceItems || []) {
        const fingerprint = item.eventType === "certificate.observed" && item.fingerprintSha256;
        if (fingerprint && !state.observedFingerprints.includes(fingerprint)) state.observedFingerprints.push(fingerprint);
      }
      return [200, { ok: true, evidenceCount: body?.evidenceItems?.length || 0 }];
    }
    return [404, { error: "unknown route" }];
  }

  const server = http.createServer(async (request, response) => {
    const send = (status, value) => {
      const payload = JSON.stringify(value);
      response.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(payload) });
      response.end(payload);
    };
    try {
      if (request.method === "GET" && request.url === STATUS_PATH) return send(200, state);
      if (request.method !== "POST" || !request.url.startsWith(PREFIX)) return send(404, { error: "unknown route" });
      const token = /^Bearer (\S+)$/.exec(request.headers.authorization || "")?.[1];
      const [status, value] = handle(request.url.slice(PREFIX.length), token, await readBody(request));
      if (status === 401) state.rejected += 1;
      return send(status, value);
    } catch {
      return send(500, { error: "failed" });
    }
  });
  return { server, state };
}

if (require.main === module) {
  const [readyFile] = process.argv.slice(2);
  const { server } = createControlPlane({ bootstrapToken: process.env.TT_ACCEPTANCE_BOOTSTRAP_TOKEN });
  delete process.env.TT_ACCEPTANCE_BOOTSTRAP_TOKEN;
  server.listen(0, "127.0.0.1", () => {
    fs.writeFileSync(readyFile, String(server.address().port), { flag: "wx" });
  });
}

module.exports = { createControlPlane, STATUS_PATH };
