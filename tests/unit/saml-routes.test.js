"use strict";

const { after, before, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { once } = require("node:events");
const apiRequire = require("node:module").createRequire(require.resolve("../../apps/api/package.json"));
const express = apiRequire("express");
const saml = require("../../apps/api/auth/saml.js");
const {
  removeProviderRuntimeStatus,
  setProviderRuntimeStatus,
} = require("../../apps/api/sso/sso-runtime-status.js");
const {
  _resetBucketsForTests,
  createSsoRateLimitMiddleware,
} = require("../../apps/api/sso/sso-rate-limit.js");

describe("SAML sign-in routes", () => {
  const audit = [];
  let user;
  let session;
  let server;

  const passport = {
    authenticate: (_name, callback) => (req, res) =>
      (req.method === "GET" ? res.sendStatus(200) : callback(null, user)),
    _strategy: () => ({
      generateServiceProviderMetadata: (_req, _decryptionCert, _signingCert, done) =>
        done(null, "<EntityDescriptor/>"),
    }),
  };

  const configure = ({ enabled = true, ready = true } = {}) => {
    saml._setSamlRuntimeForTests("acme", {
      enabled,
      strategyConfig: {
        callbackUrl: "http://localhost/auth/saml/acme/callback",
        entryPoint: "https://idp.example.test/saml",
      },
    });
    setProviderRuntimeStatus("acme", { type: "saml", signInReady: ready });
  };

  const request = async (path, init) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      redirect: "manual", ...init,
    });
    const location = response.headers.get("location");
    const { pathname, search } = location ? new URL(location) : {};
    return {
      status: response.status,
      landing: location && pathname + search,
      attemptsLeft: Number(response.headers.get("ratelimit-remaining")),
    };
  };
  const finish = (form = {}) =>
    request("/auth/saml/acme/callback", { method: "POST", body: new URLSearchParams(form) });

  /** What one callback takes from the caller's allowance, its own request included. */
  const costOf = async (form) => {
    _resetBucketsForTests();
    const first = await finish(form);
    return first.attemptsLeft - (await finish(form)).attemptsLeft;
  };

  before(async () => {
    const { SSO_RATE_LIMIT_CALLBACK_PER_MIN: previous } = process.env;
    // Slow the refill down, so that elapsed time cannot hide a charge.
    process.env.SSO_RATE_LIMIT_CALLBACK_PER_MIN = "1";
    const app = express();
    app.post("/auth/saml/:provider/callback", createSsoRateLimitMiddleware({ phase: "callback" }));
    if (previous === undefined) delete process.env.SSO_RATE_LIMIT_CALLBACK_PER_MIN;
    else process.env.SSO_RATE_LIMIT_CALLBACK_PER_MIN = previous;
    app.use((req, _res, next) => {
      req.session = session;
      req.logIn = (_user, done) => done();
      next();
    });
    await saml.setupSamlStrategy(passport, {}, class {}, {
      loadProviders: async () => [],
      writeAudit: async (entry) => audit.push(entry),
    });
    app.use(saml.samlRoutes(passport, express));
    server = app.listen(0, "127.0.0.1");
    await once(server, "listening");
  });

  beforeEach(() => {
    audit.length = 0;
    session = {};
    user = { id: 1 };
    _resetBucketsForTests();
    configure();
  });

  after(async () => {
    saml._resetSamlRuntimeForTests();
    removeProviderRuntimeStatus("acme");
    _resetBucketsForTests();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  it("neither starts nor finishes a sign-in with a provider that is off or not ready", async () => {
    for (const state of [{ enabled: false }, { ready: false }]) {
      configure(state);
      assert.equal((await request("/auth/saml/acme")).landing, "/login?error=saml_failed");
      assert.equal((await finish()).landing, "/login?error=provider_disabled");
    }
    assert.equal((await request("/auth/saml/unknown")).landing, "/login?error=saml_failed");
    assert.deepEqual(session, {});
  });

  it("publishes metadata of an enabled provider before it can sign anyone in", async () => {
    configure({ ready: false });
    assert.equal((await request("/auth/saml/acme/metadata")).status, 200);
    configure({ enabled: false });
    assert.equal((await request("/auth/saml/acme/metadata")).status, 501);
  });

  it("lands on the requested page of the dashboard and nowhere else", async () => {
    for (const [RelayState, landing] of [
      ["/account?tab=security", "/account?tab=security"],
      ["https://attacker.example.test/", "/dashboard"],
      ["//attacker.example.test/", "/dashboard"],
      ["", "/dashboard"],
    ]) {
      assert.equal((await finish({ RelayState })).landing, landing);
    }
    assert.equal(session.sso.providerSlug, "acme");
    assert.equal(session.sso.protocol, "saml");
  });

  it("records a verified message without a user as a failed sign-in", async () => {
    user = false;
    assert.equal((await finish()).landing, "/login?error=saml_failed");
    assert.deepEqual(audit.map(({ action, metadata }) => [action, metadata.reason]), [["LOGIN_FAILED", "no_user"]]);
    assert.deepEqual(session, {});
  });

  it("charges a refused callback more than a sign-in", async () => {
    assert.equal(await costOf(), 1);
    user = false;
    assert.equal(await costOf(), 2);
    configure({ enabled: false });
    assert.equal(await costOf(), 2);
  });
});
