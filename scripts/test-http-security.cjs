#!/usr/bin/env node
"use strict";

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");

async function verifyHttpSecurity(apiEntry, loginLimit) {
  assert.ok(Number.isInteger(loginLimit) && loginLimit > 0);
  const port = process.env.PORT || "4000";
  const endpoint = new URL("http://127.0.0.1:" + port);
  const api = spawn(process.execPath, [apiEntry], {
    stdio: ["ignore", "inherit", "inherit"],
    env: {
      ...process.env,
      CERTOPS_ENABLED: "false",
      MCP_OPERATOR_INTERFACE_ENABLED: "false",
      MCP_OPERATOR_WRITES_ENABLED: "false",
    },
  });
  let startupError;
  api.once("error", (error) => { startupError = error; });

  function request(path, options = {}) {
    return fetch(new URL(path, endpoint), {
      ...options,
      signal: AbortSignal.timeout(5000),
    });
  }

  try {
    const deadline = Date.now() + 60000;
    let ready = false;
    while (!ready && Date.now() < deadline) {
      if (startupError) throw startupError;
      if (api.exitCode !== null || api.signalCode !== null) {
        throw new Error("Disposable API exited before it was ready");
      }
      const response = await request("/").catch(() => undefined);
      ready = response?.ok === true;
      await response?.body?.cancel();
      if (!ready) await delay(250);
    }
    assert.ok(ready, "Disposable API must become ready");

    const csrf = await request("/api/csrf-token");
    assert.equal(csrf.status, 200);
    const { csrfToken } = await csrf.json();
    assert.ok(typeof csrfToken === "string" && csrfToken.length > 0);
    const cookie = csrf.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
    assert.ok(cookie, "The API must issue the CSRF cookie");

    async function login(email, csrfHeader, password = "fixture-password") {
      const headers = { "content-type": "application/json", cookie };
      if (csrfHeader !== undefined) headers["x-csrf-token"] = csrfHeader;
      return request("/auth/login", {
        method: "POST",
        headers,
        body: JSON.stringify({ email, password }),
      });
    }

    const email = "security-" + randomUUID() + "@example.test";
    for (const incorrectToken of [undefined, "mismatched-fixture-token"]) {
      const denied = await login(email, incorrectToken);
      assert.equal(denied.status, 403);
      assert.equal((await denied.json()).code, "EBADCSRFTOKEN");
    }
    const invalid = await login("", csrfToken);
    assert.equal(invalid.status, 400);
    assert.ok((await invalid.json()).error);

    for (let attempt = 0; attempt < loginLimit; attempt += 1) {
      const denied = await login(email, csrfToken);
      assert.equal(denied.status, 401, "A CSRF-authorized attempt reaches authentication until the email bucket fills");
      assert.equal((await denied.json()).error, "Invalid credentials");
    }
    const limited = await login(email, csrfToken);
    assert.equal(limited.status, 429);
    assert.equal((await limited.json()).error, "Too many login attempts for this account, please try again later.");
    assert.ok(Number(limited.headers.get("retry-after")) > 0);

    const unrelated = await login("security-" + randomUUID() + "@example.test", csrfToken);
    assert.equal(unrelated.status, 401, "The exhausted bucket must stay scoped to the fixture email");
    assert.equal((await unrelated.json()).error, "Invalid credentials");

    assert.ok(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD, "Disposable admin credentials are required");
    const signedIn = await login(process.env.ADMIN_EMAIL, csrfToken, process.env.ADMIN_PASSWORD);
    assert.equal(signedIn.status, 200);
    const sessionCookie = signedIn.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
    assert.ok(sessionCookie, "A successful login must issue a session cookie");
    await signedIn.body?.cancel();
    const session = await request("/api/session", { headers: { cookie: sessionCookie } });
    assert.equal(session.status, 200);
    assert.equal((await session.json()).loggedIn, true);

    const userHeaders = {
      cookie: `${sessionCookie}; ${cookie}`,
      "x-csrf-token": csrfToken,
      "content-type": "application/json",
    };
    const created = await request("/api/v1/workspaces", {
      method: "POST", headers: userHeaders, body: JSON.stringify({ name: "Automation security fixture" }),
    });
    assert.equal(created.status, 201);
    const workspaceId = (await created.json()).id;
    const managementPath = `/api/v1/workspaces/${workspaceId}/automation-tokens`;
    const issued = await request(managementPath, {
      method: "POST", headers: userHeaders,
      body: JSON.stringify({ name: "Automation fixture", scopes: ["scan", "import", "renew"] }),
    });
    assert.equal(issued.status, 201);
    const { token, plaintextToken } = await issued.json();
    assert.ok(token.inventory_token_id, "Expiry tracking is enabled by default");
    assert.equal(new Date(token.expires_at) - new Date(token.created_at), 90 * 86400_000);
    const auth = { authorization: `Bearer ${plaintextToken}`, "content-type": "application/json" };
    const vaultScan = "/api/v1/integrations/vault/scan";
    async function check(path, status, { headers = auth, body = {}, code } = {}) {
      const response = await request(path, { method: "POST", headers, body: JSON.stringify(body) });
      assert.equal(response.status, status, path);
      if (code) assert.equal((await response.json()).code, code, path);
      else await response.body?.cancel();
    }
    assert.equal((await request(managementPath, { headers: auth })).status, 401);
    // The real app must reach the CertOps flag gate without a workspace session.
    await check(`/api/v1/workspaces/${workspaceId}/automation-renewals/preview`, 404, {
      body: { identityId: randomUUID() },
      code: "NOT_FOUND",
    });
    await check(vaultScan, 400);
    await check(vaultScan, 401, { headers: { ...auth, authorization: "Bearer ttauto_invalid" } });
    await check(vaultScan, 403, { headers: { ...auth, cookie: userHeaders.cookie }, code: "EBADCSRFTOKEN" });
    await check(vaultScan, 401, { headers: { ...auth, ...userHeaders } });
    await check(`${vaultScan}/`, 403, { code: "EBADCSRFTOKEN" });
    await check("/api/v1/integrations/vault/mounts", 403, { code: "EBADCSRFTOKEN" });
    await check("/api/v1/integrations/vault/mounts", 401, { headers: { ...auth, ...userHeaders } });
    await check(vaultScan, 403, { body: { workspace_id: randomUUID() }, code: "AUTOMATION_WORKSPACE_MISMATCH" });
    await check("/api/v1/integrations/import", 403, { body: { cleanup: { enabled: true } }, code: "AUTOMATION_SCOPE_DENIED" });
    await check("/api/v1/integrations/vault/import", 400);
    const revoked = await request(`${managementPath}/${token.id}`, { method: "DELETE", headers: userHeaders });
    assert.equal(revoked.status, 200);
    assert.equal((await revoked.json()).token.status, "revoked");
    await check(vaultScan, 401);

    console.log("Verified session CSRF, login throttling, and the automation token boundary on the disposable API");
  } finally {
    api.kill();
  }
}

if (process.argv[2] === "--container") {
  verifyHttpSecurity(process.argv[3], Number(process.argv[4])).catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
} else {
  const coreRoot = resolve(__dirname, "..");
  const run = spawnSync("docker", [
    "compose", "-f", resolve(coreRoot, "deploy/compose/docker-compose.test.yml"),
    "run", "--no-deps", "--rm", "-T",
    "-e", "NODE_ENV=development",
    "-e", "HOST=127.0.0.1",
    "-e", "NODE_OPTIONS=",
    "-e", "NODE_V8_COVERAGE=",
    "-e", "LOGIN_EMAIL_RATE_LIMIT_MAX=2",
    "api", "node", "-", "--container", "index.js", "2",
  ], {
    cwd: coreRoot,
    input: readFileSync(__filename),
    stdio: ["pipe", "inherit", "inherit"],
  });
  if (run.error) console.error(run.error);
  process.exitCode = run.status ?? 1;
}
