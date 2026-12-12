"use strict";

const { it } = require("node:test");
const assert = require("node:assert/strict");
const {
  getOidcCallbackUrl,
  getSamlCallbackUrl,
  getSamlMetadataUrl,
} = require("../../apps/api/sso/callback-urls.js");
const { absoluteAuthRouteUrl } = require("../../apps/api/sso/login-redirect.js");
const { buildComputedUrls } = require("../../apps/api/sso/sso-computed-urls.js");

const cases = [
  ["https://tt.example.test", "https://tt.example.test"],
  ["https://tt.example.test/api/", "https://tt.example.test"],
  ["https://tt.example.test/tenant/api", "https://tt.example.test/tenant"],
  ["https://tt.example.test/api/api", "https://tt.example.test/api"],
  ["https://api", "https://api"],
];

for (const [configured, base] of cases) {
  it("uses the same SSO paths in the API and dashboard for " + configured, async (t) => {
    const previous = process.env.API_URL;
    t.after(() => {
      if (previous === undefined) delete process.env.API_URL;
      else process.env.API_URL = previous;
    });
    process.env.API_URL = configured;

    const oidc = base + "/auth/oidc/keycloak/callback";
    const saml = base + "/auth/saml/keycloak-saml/callback";
    const metadata = base + "/auth/saml/keycloak-saml/metadata";
    const start = base + "/auth/oidc/keycloak";
    assert.equal(getOidcCallbackUrl("keycloak"), oidc);
    assert.equal(getSamlCallbackUrl("keycloak-saml"), saml);
    assert.equal(getSamlMetadataUrl("keycloak-saml"), metadata);
    assert.equal(absoluteAuthRouteUrl("/auth/oidc/keycloak"), start);

    const { resolveApiBaseUrl } = await import("../../apps/dashboard/src/utils/resolveApiBaseUrl.js");
    const {
      buildSsoLoginUrl,
      computedCallbackUrl,
      computedMetadataUrl,
    } = await import("../../apps/dashboard/src/lib/sso-ui-shared.js");
    const previousWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
    t.after(() => {
      if (previousWindow) Object.defineProperty(globalThis, "window", previousWindow);
      else delete globalThis.window;
    });
    globalThis.window = {
      __ENV__: { API_URL: configured },
      location: { hostname: "app.example.test", origin: "https://app.example.test" },
    };
    const browserApiBase = resolveApiBaseUrl();
    assert.equal(browserApiBase, base);
    assert.equal(computedCallbackUrl(browserApiBase, "oidc", "keycloak"), oidc);
    assert.equal(computedCallbackUrl(browserApiBase, "saml", "keycloak-saml"), saml);
    assert.equal(computedMetadataUrl(browserApiBase, "keycloak-saml"), metadata);
    assert.equal(buildSsoLoginUrl({ type: "oidc", slug: "keycloak" }, null, browserApiBase), start);
  });
}

it("leaves manually registered callback URLs unchanged", () => {
  const callback = "https://sso.example.test/api/auth/oidc/customer/callback";
  assert.equal(
    buildComputedUrls({ slug: "customer", type: "oidc", config: { callback_url: callback } }).callback_url,
    callback,
  );
});
