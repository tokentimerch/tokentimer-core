"use strict";

const { after, before, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { once } = require("node:events");
const apiRequire = require("node:module").createRequire(require.resolve("../../apps/api/package.json"));
const express = apiRequire("express");
const { Passport } = apiRequire("passport");
const saml = require("../../apps/api/auth/saml.js");
const { _stopSamlCacheCleanupTimerForTests } = require("../../apps/api/sso/saml-cache-provider.js");
const { removeProviderRuntimeStatus } = require("../../apps/api/sso/sso-runtime-status.js");

const encode = (xml) => Buffer.from(xml).toString("base64");

describe("SAML sign-in that signs nobody in", () => {
  const audit = [];
  let read;
  let profile;
  let origin;
  let server;

  /** Like passport-saml, it ignores the promise that the profile check returns. */
  class SamlStrategy {
    constructor({ getSamlOptions }, checkProfile) {
      Object.assign(this, { getSamlOptions, checkProfile });
    }

    authenticate(req) {
      this.getSamlOptions(req, (refusal) => {
        if (refusal) return this.error(refusal);
        read += 1;
        if (req.body?.SAMLRequest) {
          // The library answers a logout before the session is saved.
          this.redirect("https://idp.example.test/logout");
          return this.error(new Error("session not saved"));
        }
        return this.checkProfile(req, profile, (error, user) => {
          if (error) this.error(error);
          else if (user) this.success(user);
          else this.fail();
        });
      });
    }
  }

  const finishSignIn = async (message, query = "") => {
    const response = await fetch(`${origin}/auth/saml/acme/callback${query}`, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(5_000),
      headers: { "content-type": "application/json" },
      body: JSON.stringify(message),
    });
    const { pathname, search } = new URL(response.headers.get("location"));
    return pathname + search;
  };
  const refusals = () => audit.map(({ action, metadata }) => [action, metadata.reason]);

  before(async () => {
    const passport = new Passport();
    const pool = { query: async () => ({ rows: [] }) };
    await saml.setupSamlStrategy(passport, pool, SamlStrategy, {
      loadProviders: async () => [{
        slug: "acme",
        type: "saml",
        enabled: true,
        config: {
          entry_point: "https://idp.example.test/saml",
          issuer: "https://sp.example.test",
          cert: "certificate",
          validate_in_response_to: "never",
        },
      }],
      logger: { info() {}, warn() {}, error() {} },
      writeAudit: async (entry) => audit.push(entry),
    });
    const app = express();
    app.use(express.json());
    app.use(saml.samlRoutes(passport, express));
    app.use((error, _req, res, next) =>
      res.headersSent ? next(error) : res.status(error.status || 500).json({ code: error.code }));
    server = app.listen(0, "127.0.0.1");
    await once(server, "listening");
    origin = `http://127.0.0.1:${server.address().port}`;
  });

  beforeEach(() => {
    audit.length = 0;
    read = 0;
    profile = null;
  });

  after(async () => {
    _stopSamlCacheCleanupTimerForTests();
    saml._resetSamlRuntimeForTests();
    removeProviderRuntimeStatus("acme");
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  it("refuses an answer without a profile", async () => {
    assert.equal(await finishSignIn({ SAMLResponse: encode("<Response/>") }), "/login?error=saml_failed");
    assert.equal(read, 1);
    assert.deepEqual(refusals(), [["LOGIN_FAILED", "no_user"]]);
  });

  it("refuses an answer when its profile check fails unexpectedly", async () => {
    profile = {
      get firstName() {
        throw new Error("unreadable attribute");
      },
    };
    assert.equal(await finishSignIn({ SAMLResponse: encode("<Response/>") }), "/login?error=saml_failed");
    assert.deepEqual(refusals(), [["LOGIN_FAILED", "callback_error"]]);
  });

  it("keeps running when an error follows the response", async () => {
    assert.equal(await finishSignIn({ SAMLRequest: encode("<LogoutRequest/>") }), "/logout");
    assert.equal(await finishSignIn({ SAMLResponse: encode("<Response/>") }), "/login?error=saml_failed");
  });

  it("refuses an unexpected message before the library reads it", async () => {
    const message = encode("<Response/>");
    for (const [body, query] of [
      [{ SAMLResponse: {} }],
      [{ SAMLRequest: [...Buffer.from("<Response/>")] }],
      [{ SAMLResponse: encode("<Response>") }],
      [{ SAMLResponse: message, SAMLRequest: "?" }],
      [{}, `?SAMLResponse=${message}`],
      [{ SAMLResponse: message }, `?SAMLRequest=${message}`],
    ]) {
      audit.length = 0;
      assert.equal(await finishSignIn(body, query), "/login?error=saml_failed");
      assert.deepEqual(refusals(), [["LOGIN_FAILED", "message_refused"]]);
    }
    const start = await fetch(`${origin}/auth/saml/acme?SAMLResponse=${message}`);
    assert.equal(start.status, 400);
    assert.deepEqual(await start.json(), { code: "message_refused" });
    assert.equal(read, 0);
  });
});

it("keeps a provider offline when its configured decryption key is unavailable", async (t) => {
  t.after(() => {
    _stopSamlCacheCleanupTimerForTests();
    saml._resetSamlRuntimeForTests();
    removeProviderRuntimeStatus("office");
  });
  const { MultiSamlStrategy } = apiRequire("@node-saml/passport-saml");
  const provider = {
    slug: "office", type: "saml", enabled: true, secrets_set: ["decryption_key"],
    config: {
      entry_point: "https://idp.example.test/saml",
      issuer: "https://sp.example.test",
      cert: "certificate",
    },
  };
  for (const readFails of [true, false]) {
    const warnings = [];
    const pool = {
      async query(sql) {
        if (sql.includes("FROM sso_providers")) return { rows: [{ id: "office" }] };
        if (readFails) throw new Error("private storage details");
        return { rows: [] };
      },
    };
    const result = await saml.setupSamlStrategy(new Passport(), pool, MultiSamlStrategy, {
      loadProviders: async () => [provider],
      logger: { info() {}, error() {}, warn: (...args) => warnings.push(args) },
    });
    assert.equal(result.registered, false);
    assert.doesNotMatch(JSON.stringify(warnings), /private storage details/);
  }
});
