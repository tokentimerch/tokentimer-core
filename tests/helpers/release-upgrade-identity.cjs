"use strict";

const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { createRequire } = require("node:module");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
const apiRequire = createRequire(path.resolve(__dirname, "../../apps/api/package.json"));

function createReleaseIdentity() {
  return {
    email: "release-upgrade@example.test",
    password: randomBytes(24).toString("hex"),
    sessionSecret: randomBytes(32).toString("hex"),
    signingKey: randomBytes(32).toString("hex"),
    registrationKey: randomBytes(32).toString("hex"),
    credentialPepper: randomBytes(32).toString("hex"),
    ssoKeyring: JSON.stringify({ primary: "rehearsal", keys: { rehearsal: randomBytes(32).toString("base64") } }),
  };
}

// The two sources use the same frozen lockfile. Resolve first-party modules
// from the archived source while reusing the installed external dependencies.
function linkArchivedWorkspacePackages(directory, installedRoot) {
  const packages = path.join(directory, "packages");
  const scope = path.join(directory, "node_modules", "@tokentimer");
  fs.mkdirSync(scope, { recursive: true });
  const linkExternalDependencies = (relative, manifest) => {
    const dependencies = { ...manifest.dependencies, ...manifest.optionalDependencies };
    for (const name of Object.keys(dependencies)) {
      if (name.startsWith("@tokentimer/")) continue;
      const installed = path.join(installedRoot, relative, "node_modules", name);
      if (!fs.existsSync(installed)) {
        if (Object.hasOwn(manifest.dependencies || {}, name)) {
          throw new Error(`Missing installed dependency ${name} for ${relative}; run pnpm install --frozen-lockfile`);
        }
        continue;
      }
      const archived = path.join(directory, relative, "node_modules", name);
      fs.mkdirSync(path.dirname(archived), { recursive: true });
      fs.symlinkSync(fs.realpathSync(installed), archived, "junction");
    }
  };
  for (const entry of fs.readdirSync(packages, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const packageDir = path.join(packages, entry.name);
    const manifest = path.join(packageDir, "package.json");
    if (!fs.existsSync(manifest)) continue;
    const pkg = JSON.parse(fs.readFileSync(manifest, "utf8"));
    const match = /^@tokentimer\/([a-z0-9-]+)$/.exec(pkg.name);
    if (match) fs.symlinkSync(packageDir, path.join(scope, match[1]), "junction");
    linkExternalDependencies(path.join("packages", entry.name), pkg);
  }
  linkExternalDependencies("apps/api", JSON.parse(fs.readFileSync(path.join(directory, "apps/api/package.json"), "utf8")));
  linkExternalDependencies("apps/worker", JSON.parse(fs.readFileSync(path.join(directory, "apps/worker/package.json"), "utf8")));
}

async function withReleaseApi(directory, env, identity, bootstrap, check, { publicOrigin } = {}) {
  const listener = net.createServer();
  listener.listen(identity.apiPort || 0, "127.0.0.1");
  await once(listener, "listening");
  const { port } = listener.address();
  identity.apiPort = port;
  await new Promise((resolve, reject) => listener.close(error => error ? reject(error) : resolve()));
  const baseUrl = `http://127.0.0.1:${port}`;
  const advertisedUrl = publicOrigin || baseUrl;

  const child = spawn(process.execPath, [path.join(directory, "apps/api/index.js")], {
    cwd: directory,
    env: {
      ...env,
      HOST: "127.0.0.1",
      TRUST_PROXY_HOPS: "1",
      PORT: String(port),
      API_URL: advertisedUrl,
      APP_URL: advertisedUrl,
      PUBLIC_APP_URL: advertisedUrl,
      PUBLIC_BASE_URL: advertisedUrl,
      SESSION_SECRET: identity.sessionSecret,
      CERTOPS_ENABLED: "true",
      CERTOPS_SIGNING_ENCRYPTION_KEY: identity.signingKey,
      CERTOPS_REGISTRATION_ENCRYPTION_KEY: identity.registrationKey,
      CREDENTIAL_PEPPER: identity.credentialPepper,
      MCP_OPERATOR_INTERFACE_ENABLED: "true",
      MCP_OPERATOR_REMOTE_ENABLED: "true",
      MCP_PUBLIC_URL: `${baseUrl}/api/v1/operator/mcp`,
      SSO_SECRETS_KEYRING: identity.ssoKeyring,
      ADMIN_EMAIL: identity.email,
      ...(bootstrap ? { ADMIN_PASSWORD: identity.password } : {}),
    },
    stdio: "ignore",
  });
  const exited = once(child, "exit");
  // Handle spawn errors even if they arrive during an HTTP readiness probe.
  let spawnError;
  exited.catch(error => { spawnError = error; });
  try {
    for (let attempt = 0; attempt < 100; attempt++) {
      assert.ifError(spawnError);
      assert.equal(child.exitCode, null, "Disposable release API exited before health");
      const response = await fetch(`${baseUrl}/health`, {
        signal: AbortSignal.timeout(1000),
      }).catch(() => undefined);
      if (response?.ok) return await check(baseUrl);
      await delay(250);
    }
    assert.fail("Disposable release API did not become healthy");
  } finally {
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
      child.kill();
      try { await exited; } finally { clearTimeout(timer); }
    }
  }
}

function releaseClient(baseUrl) {
  const cookies = new Map();
  let csrf;
  return {
    async request(route, method = "GET", body, options = {}) {
      const response = await fetch(new URL(route, baseUrl), {
        method,
        redirect: options.redirect || "error",
        signal: AbortSignal.timeout(15000),
        headers: {
          "content-type": options.form ? "application/x-www-form-urlencoded" : "application/json",
          ...(options.bearer ? { authorization: `Bearer ${options.bearer}` } : {
            cookie: [...cookies].map(pair => pair.join("=")).join("; "),
            ...(csrf ? { "x-csrf-token": csrf } : {}),
          }),
          ...options.headers,
        },
        ...(body === undefined ? {} : {
          body: options.form ? new URLSearchParams(body).toString() : JSON.stringify(body),
        }),
      });
      if (!options.bearer) {
        for (const header of response.headers.getSetCookie()) {
          const pair = header.split(";", 1)[0];
          const boundary = pair.indexOf("=");
          cookies.set(pair.slice(0, boundary), pair.slice(boundary + 1));
        }
      }
      const value = await response.text();
      let json;
      try { json = JSON.parse(value); } catch { /* Redirect or empty response. */ }
      return { status: response.status, body: json, headers: response.headers, ...(options.rawResponse ? { text: value } : {}) };
    },
    async refreshCsrf() {
      const response = await this.request("/api/csrf-token");
      assert.equal(response.status, 200, "CSRF initialization failed");
      csrf = response.body?.csrfToken;
      assert.ok(csrf, "API returned no CSRF token");
    },
  };
}

async function loginReleaseUser(baseUrl, identity, { wrongPassword = false } = {}) {
  const session = releaseClient(baseUrl);
  const login = password => session.request("/auth/login", "POST", { email: identity.email, password });
  if (wrongPassword) {
    assert.equal((await login(randomBytes(24).toString("hex"))).status, 401, "Wrong password was accepted");
  }
  const accepted = await login(identity.password);
  assert.equal(accepted.status, 200, "Original password failed real API login");
  assert.ok(accepted.headers.getSetCookie().length, "Login did not establish a session");
  if (identity.totpSecret) {
    assert.equal(accepted.body?.requires2FA, true, "Enrolled user must receive a 2FA challenge");
    assert.equal((await session.request("/api/session")).body?.loggedIn, false, "Password alone authenticated a 2FA user");
    const token = await currentTotp(identity.totpSecret);
    const wrong = String((Number(token[0]) + 1) % 10) + token.slice(1);
    assert.equal((await session.request("/auth/verify-2fa", "POST", { token: wrong })).status, 401, "Incorrect six-digit TOTP was accepted");
    const verify = await session.request("/auth/verify-2fa", "POST", { token });
    assert.equal(verify.status, 200, "Original TOTP secret failed");
    assert.equal(verify.body?.success, true, "2FA verification did not establish login");
  } else {
    assert.ok(accepted.body?.user?.id, "Login did not return the local user");
  }
  const authenticated = await session.request("/api/session");
  assert.equal(authenticated.body?.loggedIn, true, "Expected an authenticated session");
  await session.refreshCsrf();
  return { session, userId: authenticated.body.user.id };
}

async function assertReleaseLogin(baseUrl, identity) {
  const { userId } = await loginReleaseUser(baseUrl, identity, { wrongPassword: true });
  return userId;
}

async function currentTotp(secret) {
  const remaining = 30000 - (Date.now() % 30000);
  if (remaining < 3000) await delay(remaining + 100);
  return apiRequire("otplib").generateSync({ secret });
}

async function enrollReleaseTotp(baseUrl, account) {
  const { session } = await loginReleaseUser(baseUrl, account);
  const setup = await session.request("/api/account/2fa/setup", "POST", {});
  assert.equal(setup.status, 200, "2FA setup failed");
  const secret = setup.body?.secret;
  assert.ok(secret, "2FA setup did not return a secret");
  assert.equal((await session.request("/api/account/2fa/enable", "POST", { token: await currentTotp(secret) })).status, 200);
  account.totpSecret = secret;
}

async function seedReleaseUser(client, label) {
  const account = {
    email: `release-${label}@example.test`,
    password: releasePassword(),
  };
  const { rows } = await client.query(
    "INSERT INTO users(email, display_name, password_hash, email_verified, auth_method) VALUES ($1, $2, $3, true, 'local') RETURNING id",
    [account.email, label, await apiRequire("bcryptjs").hash(account.password, 10)],
  );
  account.id = rows[0].id;
  return account;
}

function releasePassword() {
  // Keep random bytes while satisfying the product's no-three-repeats rule.
  return "Release-42!" + randomBytes(18).toString("hex").match(/../g).join("-");
}

async function snapshotReleaseIdentity(client, userId) {
  const { rows } = await client.query(`
    SELECT u.id, u.email, u.auth_method, u.email_verified, u.is_admin, u.is_admin_manual,
           w.id AS workspace_id, w.name, w.created_by, w.is_personal_default, m.role,
           s.delivery_window_start, s.delivery_window_end, s.delivery_window_tz
      FROM users u
      JOIN workspaces w ON w.created_by = u.id
      JOIN workspace_memberships m ON m.workspace_id = w.id AND m.user_id = u.id
      JOIN workspace_settings s ON s.workspace_id = w.id
     WHERE u.id = $1`, [userId]);
  assert.equal(rows.length, 1, "Expected one bootstrap workspace with its explicit membership and settings");
  return rows[0];
}

module.exports = {
  createReleaseIdentity, linkArchivedWorkspacePackages, withReleaseApi, assertReleaseLogin, snapshotReleaseIdentity,
  releaseClient, loginReleaseUser, enrollReleaseTotp, seedReleaseUser, releasePassword,
};
