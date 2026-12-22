"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { randomBytes, randomUUID } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { startTlsProxy, ready, realm } = require("./keycloak-sso-fixture.cjs");
const { loginReleaseUser } = require("./release-upgrade-identity.cjs");

const providers = "/api/admin/sso/providers";
const samlStart = "/auth/saml/saml";
const samlCallback = samlStart + "/callback";
const docker = (...args) => execFileSync("docker", args, {
  encoding: "utf8", timeout: 30000, windowsHide: true, stdio: ["ignore", "pipe", "pipe"],
}).trim();

async function startReleaseSaml(apiUrl, directory, image) {
  const { chromium } = require("playwright");
  // The browser needs a real HTTPS relying-party origin for the secure
  // correlation cookie. Keep the IdP itself on an isolated loopback port.
  const proxy = await startTlsProxy(Number(new URL(apiUrl).port));
  const scope = "tt-release-saml-" + randomUUID();
  const ownershipLabel = "ch.tokentimer.upgrade-saml";
  const password = "Tt9!" + randomBytes(24).toString("hex");
  const realmFile = path.join(directory, "realm.json");
  let container;
  let browser;
  const close = async () => {
    const failures = (await Promise.allSettled([browser?.close(), proxy.close()]))
      .filter(result => result.status === "rejected").map(result => result.reason);
    try {
      if (container) {
        assert.equal(docker("inspect", "--format", `{{index .Config.Labels "${ownershipLabel}"}}`, container), scope);
        docker("rm", "-fv", container);
      }
    } catch {
      failures.push(new Error("Could not remove the owned SAML IdP container"));
    }
    if (failures.length) throw new AggregateError(failures, "SAML fixture cleanup failed");
  };
  try {
    fs.writeFileSync(realmFile, JSON.stringify(realm(proxy.url, proxy.url, randomBytes(24).toString("hex"), password)),
      { flag: "wx" });
    container = docker("create", "--name", scope, "--label", `${ownershipLabel}=${scope}`,
      "--pull=never", "-p", "127.0.0.1::8080",
      "--mount", `type=bind,src=${realmFile},dst=/opt/keycloak/data/import/tt-test-realm.json,readonly`,
      image, "start-dev", "--import-realm");
    docker("start", container);
    const port = docker("port", container, "8080/tcp").split(":").at(-1);
    const issuer = `http://127.0.0.1:${port}/realms/tt-test`;
    await ready(issuer + "/.well-known/openid-configuration");
    browser = await chromium.launch();
    const metadata = await fetch(issuer + "/protocol/saml/descriptor", { signal: AbortSignal.timeout(10000) });
    assert.equal(metadata.status, 200, "Disposable IdP metadata was unavailable");
    const page = await browser.newPage();
    let certificate;
    try {
      certificate = await page.evaluate(xml => {
        const doc = new DOMParser().parseFromString(xml, "application/xml");
        const signing = [...doc.getElementsByTagNameNS("*", "KeyDescriptor")]
          .find(node => node.getAttribute("use") === "signing");
        return signing?.getElementsByTagNameNS("*", "X509Certificate")[0]?.textContent?.replace(/\s/g, "");
      }, await metadata.text());
    } finally {
      await page.close();
    }
    assert.ok(certificate?.length, "IdP metadata omitted its signing certificate");
    return {
      browser, close, password, publicUrl: proxy.url,
      config: {
        issuer: proxy.url + "/saml",
        entry_point: issuer + "/protocol/saml",
        cert: "-----BEGIN CERTIFICATE-----\n" + certificate.match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----",
        want_authn_response_signed: true,
      },
    };
  } catch (error) {
    try { await close(); } catch (cleanup) { throw new AggregateError([error, cleanup], "SAML fixture setup and cleanup failed"); }
    throw error;
  }
}

async function switchProvider(admin, from, to) {
  // Core permits one active provider. Disable rather than retire the old
  // provider so its linked identities, mappings and grants remain in scope.
  assert.equal((await admin.request(`${providers}/${from}`, "PUT", { enabled: false })).status, 200,
    "Local administrator could not disable the active SSO provider");
  assert.equal((await admin.request(`${providers}/${to}`, "PUT", { enabled: true })).status, 200,
    "Local administrator could not enable the saved SSO provider");
}

async function snapshotSaml(client) {
  return (await client.query(`
    SELECT p.id, p.config, p.enabled, m.id AS mapping_id, m.idp_group, m.role, m.workspace_id
      FROM sso_providers p JOIN sso_group_role_mappings m ON m.provider_slug=p.slug
     WHERE p.slug='saml'`)).rows;
}

async function seedReleaseSaml(client, admin, idp, workspaceId, activeProviderSlug) {
  const saved = await admin.request(providers, "POST", {
    slug: "saml", type: "saml", enabled: false, displayName: "Release SAML", config: idp.config,
  });
  assert.equal(saved.status, 201, "Historical SAML provider creation failed");
  const mapping = await admin.request("/api/admin/sso/group-mappings", "POST", {
    provider_slug: "saml", idp_group: "qa-viewers", role: "viewer", workspace_id: workspaceId,
  });
  assert.equal(mapping.status, 201, "Historical SAML group mapping creation failed");
  await switchProvider(admin, activeProviderSlug, "saml");
  const provider = await snapshotSaml(client);
  assert.equal(provider.length, 1);
  assert.equal(provider[0].enabled, true, "SAML must be active in the pre-upgrade backup");
  return { workspaceId, provider, providerSlug: "saml" };
}

async function browserLogin(idp, check, tamper = false) {
  const context = await idp.browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const page = await context.newPage();
    const callback = idp.publicUrl + samlCallback;
    let signedForm;
    await page.route(callback, async route => {
      const original = route.request().postData();
      signedForm = new URLSearchParams(original);
      if (!tamper) return route.continue();
      // Alter only signed content. Keep the real callback state so the
      // rejection cannot be explained by a missing correlation cookie.
      const xml = Buffer.from(signedForm.get("SAMLResponse") || "", "base64").toString("utf8");
      const changed = xml.replaceAll("saml@example.test", "unauthorized@example.test");
      if (changed === xml) {
        await route.abort();
        return;
      }
      const altered = new URLSearchParams(signedForm);
      altered.set("SAMLResponse", Buffer.from(changed).toString("base64"));
      return route.continue({ postData: altered.toString() });
    });
    await page.goto(idp.publicUrl + samlStart + "?next=%2Fworkspaces", { waitUntil: "domcontentloaded" });
    await page.locator("#username").fill("saml-user", { timeout: 15000 });
    const correlation = (await context.cookies(idp.publicUrl)).find(cookie => cookie.name === "__Host-tt-saml-browser");
    assert.ok(correlation?.secure && correlation.httpOnly && correlation.sameSite === "None", "Secure SAML correlation cookie missing");
    try {
      await page.locator("#password").fill(idp.password);
    } catch {
      assert.fail("Could not complete synthetic IdP password entry");
    }
    await page.locator("#kc-login").click();
    const landing = tamper ? "/login" : "/workspaces";
    try {
      await page.waitForURL(url => url.origin === idp.publicUrl && url.pathname === landing, { timeout: 15000 });
    } catch {
      assert.fail(`SAML browser did not reach the expected ${tamper ? "rejection" : "successful login"} route`);
    }
    assert.ok(signedForm?.get("SAMLResponse"), "Keycloak did not post a signed SAML response");
    await check(context.request, signedForm);
  } finally {
    await context.close();
  }
}

async function assertSamlContinuity(client, apiUrl, identity, idp, fixture, foreignWorkspace) {
  assert.ok(JSON.stringify(await snapshotSaml(client)) === JSON.stringify(fixture.provider), "Saved SAML configuration or mapping changed");
  const { session: recovery, userId } = await loginReleaseUser(apiUrl, identity, { wrongPassword: true });
  assert.equal(userId, fixture.recoveryUserId ?? userId, "SAML changed the local recovery administrator");
  fixture.recoveryUserId = userId;
  assert.equal((await recovery.request(providers)).status, 200, "Local recovery admin cannot administer the active SAML provider");

  const fetchSession = async api => (await (await api.get(idp.publicUrl + "/api/session")).json());
  await browserLogin(idp, async api => {
    assert.equal((await fetchSession(api)).loggedIn, false, "Tampered signed SAML assertion authenticated");
  }, true);
  await browserLogin(idp, async (api, signedForm) => {
    const profile = await fetchSession(api);
    assert.equal(profile.loggedIn, true, "Signed SAML callback did not establish a session");
    assert.equal(profile.user.ssoProtocol, "saml");
    assert.equal(profile.user.ssoProviderSlug, "saml");
    assert.equal(profile.user.isAdmin, false);
    const link = (await client.query(`
      SELECT i.id, i.user_id, i.subject_id, i.protocol, m.role, m.source_provider_slug
        FROM external_identities i
        JOIN workspace_memberships m ON m.user_id=i.user_id AND m.workspace_id=$1
       WHERE i.provider_slug='saml'`, [fixture.workspaceId])).rows;
    assert.equal(link.length, 1, "SAML link or membership missing or duplicated");
    assert.equal(link[0].user_id, profile.user.id);
    assert.equal(link[0].subject_id, "saml@example.test");
    assert.equal(link[0].protocol, "saml");
    assert.equal(link[0].source_provider_slug, "saml");
    assert.equal(link[0].role, "viewer");
    if (fixture.link) assert.deepEqual(link, fixture.link, "SAML link changed across runtime restart");
    fixture.link = link;
    const scope = await api.get(idp.publicUrl + "/api/v1/workspaces/" + fixture.workspaceId);
    assert.equal(scope.status(), 200);
    assert.equal((await scope.json()).role, "viewer");
    assert.equal((await api.get(idp.publicUrl + "/api/v1/workspaces/" + foreignWorkspace)).status(), 403);
    assert.equal((await api.get(idp.publicUrl + providers)).status(), 403);

    const other = await idp.browser.newContext({ ignoreHTTPSErrors: true });
    try {
      const replay = await other.request.post(idp.publicUrl + samlCallback, { form: Object.fromEntries(signedForm), maxRedirects: 0 });
      assert.equal(replay.status(), 302, "Uncorrelated SAML replay was not rejected");
      const failure = new URL(replay.headers().location);
      assert.equal(failure.searchParams.get("error"), "saml_failed");
      assert.equal((await fetchSession(other.request)).loggedIn, false, "SAML response authenticated a different browser");
    } finally {
      await other.close();
    }
  });
}

module.exports = { startReleaseSaml, seedReleaseSaml, assertSamlContinuity, switchProvider };
