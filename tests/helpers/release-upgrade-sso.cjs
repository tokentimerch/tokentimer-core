"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, randomBytes, sign } = require("node:crypto");
const { once } = require("node:events");
const { createServer } = require("node:http");
const { releaseClient } = require("./release-upgrade-identity.cjs");

const slug = "rehearsal-oidc";
const clientId = "core-upgrade-rehearsal";
const subject = "stable-rehearsal-subject";
const group = "rehearsal-readers";

async function startReleaseOidcIdp() {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "rehearsal", use: "sig", alg: "RS256" };
  const secret = randomBytes(32).toString("hex");
  const claims = { sub: subject, email: "release-oidc@example.test", email_verified: true, name: "Release OIDC", groups: [group] };
  const codes = new Map();
  let baseUrl;
  let callbackUrl;
  let exchanges = 0;
  const server = createServer(async (req, res) => {
    const json = (value, status = 200) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    try {
      const url = new URL(req.url, baseUrl);
      if (url.pathname === "/.well-known/openid-configuration") return json({
        issuer: baseUrl, authorization_endpoint: baseUrl + "/authorize", token_endpoint: baseUrl + "/token",
        userinfo_endpoint: baseUrl + "/userinfo", jwks_uri: baseUrl + "/jwks", response_types_supported: ["code"],
        subject_types_supported: ["public"], id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"], code_challenge_methods_supported: ["S256"],
      });
      if (url.pathname === "/jwks") return json({ keys: [jwk] });
      if (url.pathname === "/userinfo") return json(claims);
      if (url.pathname === "/authorize") {
        if (url.searchParams.get("redirect_uri") !== callbackUrl || url.searchParams.get("client_id") !== clientId) return json({}, 400);
        const code = randomBytes(24).toString("hex");
        const nonce = url.searchParams.get("nonce");
        const challenge = url.searchParams.get("code_challenge");
        codes.set(code, { nonce, challenge });
        const callback = new URL(callbackUrl);
        callback.searchParams.set("state", url.searchParams.get("state"));
        callback.searchParams.set("code", code);
        return res.writeHead(302, { location: callback.href }).end();
      }
      if (req.method === "POST" && url.pathname === "/token") {
        let data = "";
        for await (const chunk of req) data += chunk;
        const fields = new URLSearchParams(data);
        const authorization = req.headers.authorization;
        const basic = authorization === "Basic " + Buffer.from(`${clientId}:${secret}`).toString("base64");
        const form = fields.get("client_id") === clientId && fields.get("client_secret") === secret;
        if (!basic && !form) return json({ error: "invalid_client" }, 401);
        const code = codes.get(fields.get("code"));
        codes.delete(fields.get("code"));
        const challenge = createHash("sha256").update(fields.get("code_verifier") || "").digest("base64url");
        if (!code || fields.get("redirect_uri") !== callbackUrl || (code.challenge && code.challenge !== challenge)) {
          return json({ error: "invalid_grant" }, 400);
        }
        const iat = Math.floor(Date.now() / 1000);
        const encode = data => Buffer.from(JSON.stringify(data)).toString("base64url");
        const input = `${encode({ alg: "RS256", kid: jwk.kid })}.${encode({
          ...claims, iss: baseUrl, aud: clientId, iat, exp: iat + 120, ...(code.nonce ? { nonce: code.nonce } : {}),
        })}`;
        exchanges++;
        return json({
          id_token: input + "." + sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url"),
          access_token: randomBytes(24).toString("hex"), token_type: "Bearer", expires_in: 120,
        });
      }
      return json({}, 404);
    } catch {
      res.writeHead(500).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  return {
    baseUrl, secret, get exchanges() { return exchanges; },
    // Keep the same signing key and client secret while the Core listener
    // changes ports across the published, candidate and restored runtimes.
    setCallback(apiUrl) { callbackUrl = `${apiUrl}/auth/oidc/${slug}/callback`; },
    async close() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); },
  };
}

async function seedOidcProvider(client, admin, idp, workspaceId) {
  const result = await admin.request("/api/admin/sso/providers", "POST", {
    slug, type: "oidc", enabled: true, displayName: "Release OIDC",
    config: { issuer: idp.baseUrl, client_id: clientId }, secrets: { client_secret: idp.secret },
  });
  assert.equal(result.status, 201, "Historical OIDC provider and encrypted secret creation failed");
  assert.ok(!JSON.stringify(result.body).includes(idp.secret), "Provider API exposed the stored secret");
  const mapping = await admin.request("/api/admin/sso/group-mappings", "POST", {
    provider_slug: slug, idp_group: group, role: "viewer", workspace_id: workspaceId,
  });
  assert.equal(mapping.status, 201, "Historical group mapping creation failed");
  const config = await snapshotOidcProvider(client);
  assert.equal(config.length, 1, "Historical provider secret and mapping were not persisted");
  assert.ok(!JSON.stringify(config).includes(idp.secret), "Provider secret was stored in plaintext");
  return { workspaceId, config, providerSlug: slug };
}

async function snapshotSsoMemberships(client, userIds) {
  return (await client.query(`
    SELECT user_id, workspace_id, role, invited_by, created_at::text, source, source_provider_slug
      FROM workspace_memberships WHERE user_id = ANY($1::int[])
     ORDER BY user_id, workspace_id`, [userIds])).rows;
}

async function captureSsoMemberships(client, fixtures) {
  const userIds = fixtures.map(fixture => fixture.link[0].user_id);
  const rows = await snapshotSsoMemberships(client, userIds);
  for (const { link, workspaceId, providerSlug } of fixtures) {
    assert.ok(rows.some(row =>
      row.user_id === link[0].user_id && row.workspace_id === workspaceId &&
      row.role === "viewer" && row.source === "sso" && row.source_provider_slug === providerSlug
    ), `Historical ${providerSlug} membership absent before backup`);
  }
  return { userIds, rows };
}

async function assertSsoMembershipsPreserved(client, { userIds, rows }, checkpoint) {
  // A successful login can recreate a dropped grant or restore its mapped
  // role. Take this comparison before either provider can synchronize it.
  assert.deepEqual(await snapshotSsoMemberships(client, userIds), rows,
    `SSO workspace membership history changed at ${checkpoint}`);
}

async function assertSsoMembershipGuard(client, historical, fixture, signIn) {
  const member = [fixture.link[0].user_id, fixture.workspaceId];
  const corruptions = [
    ["role change", "UPDATE workspace_memberships SET role = 'workspace_manager'"],
    ["deletion", "DELETE FROM workspace_memberships"],
  ];
  for (const [corruption, sql] of corruptions) {
    await assertSsoMembershipsPreserved(client, historical, `before ${corruption}`);
    const result = await client.query(sql + " WHERE user_id = $1 AND workspace_id = $2 AND source = 'sso'", member);
    assert.equal(result.rowCount, 1, `Could not simulate SSO membership ${corruption} in the disposable restore`);
    await assert.rejects(assertSsoMembershipsPreserved(client, historical, corruption), /SSO workspace membership history changed/);
    // The same runtime checks still pass because the real resolver repairs the grant during sign-in.
    await signIn();
  }
}

async function snapshotOidcProvider(client) {
  return (await client.query(`
    SELECT p.id, p.config, p.enabled, s.encrypted_value, m.id AS mapping_id, m.idp_group, m.role, m.workspace_id
    FROM sso_providers p
    JOIN sso_provider_secrets s ON s.provider_id=p.id AND s.secret_name='client_secret'
    JOIN sso_group_role_mappings m ON m.provider_slug=p.slug WHERE p.slug=$1`, [slug])).rows;
}

async function assertOidcContinuity(client, apiUrl, idp, fixture, foreignWorkspace) {
  const config = await snapshotOidcProvider(client);
  assert.ok(JSON.stringify(config) === JSON.stringify(fixture.config), "Provider configuration, encrypted secret or group mapping changed");
  idp.setCallback(apiUrl);
  const session = releaseClient(apiUrl);
  const initial = await session.request(`/auth/oidc/${slug}`, "GET", undefined, { redirect: "manual" });
  assert.equal(initial.status, 302, "OIDC strategy was not usable");
  const authorize = new URL(initial.headers.get("location"));
  assert.equal(authorize.origin, idp.baseUrl, "Unexpected OIDC provider origin");
  const authorization = await fetch(authorize, { redirect: "manual", signal: AbortSignal.timeout(15000) });
  assert.equal(authorization.status, 302, "Disposable IdP did not authorize");
  const callback = new URL(authorization.headers.get("location"));
  assert.equal(callback.origin, apiUrl, "OIDC callback escaped the disposable API");
  const exchanges = idp.exchanges;
  await session.request(callback.pathname + callback.search, "GET", undefined, { redirect: "manual" });
  assert.equal(idp.exchanges, exchanges + 1, "API could not authenticate to the IdP with the original client secret");
  const profile = (await session.request("/api/session")).body;
  assert.equal(profile?.loggedIn, true, "OIDC callback did not establish a session");
  assert.equal(profile.user.ssoProtocol, "oidc");
  const link = (await client.query(
    "SELECT id, user_id, subject_id, protocol FROM external_identities WHERE provider_slug=$1", [slug],
  )).rows;
  assert.equal(link.length, 1, "OIDC external identity duplicated");
  assert.equal(link[0].user_id, profile.user.id);
  assert.equal(link[0].subject_id, subject);
  if (fixture.link) assert.deepEqual(link, fixture.link, "OIDC linked identity was replaced");
  fixture.link = link;
  const allowed = await session.request(`/api/v1/workspaces/${fixture.workspaceId}`);
  assert.equal(allowed.status, 200, "Mapped SSO user could not access its workspace");
  assert.equal(allowed.body?.role, "viewer", "SSO group mapping granted an unexpected role");
  assert.equal((await session.request(`/api/v1/workspaces/${foreignWorkspace}`)).status, 403);
}

module.exports = {
  startReleaseOidcIdp, seedOidcProvider, assertOidcContinuity, captureSsoMemberships, assertSsoMembershipsPreserved,
  assertSsoMembershipGuard,
};
