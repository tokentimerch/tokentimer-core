"use strict";

const { it } = require("node:test");
const assert = require("node:assert/strict");
const { randomBytes, randomUUID, X509Certificate } = require("node:crypto");
const { once } = require("node:events");
const api = require("node:module").createRequire(require.resolve("../../apps/api/package.json"));
const { Passport } = api("passport");
const { MultiSamlStrategy } = api("@node-saml/passport-saml");
const express = api("express");
const saml = require("../../apps/api/auth/saml.js");
const { _stopSamlCacheCleanupTimerForTests } = require("../../apps/api/sso/saml-cache-provider.js");
const { probeProviderReadiness, removeProviderRuntimeStatus } = require("../../apps/api/sso/sso-runtime-status.js");
const { validateProviderConfig } = require("../../apps/api/sso/provider-config-schema.js");
const { runProviderTest } = require("../../apps/api/sso/provider-test.js");
const { encryptSecret, secretAad, _resetKeyringForTests } = require("../../apps/api/sso/secrets-keyring.js");
const { generateSelfSignedCert } = require("../../scripts/proxy-smoke/cert-gen.js");

const signing = generateSelfSignedCert();
const encryption = generateSelfSignedCert();
const config = {
  entry_point: "https://idp.example.test/sso",
  issuer: "https://sp.example.test/saml",
  cert: generateSelfSignedCert().certPem,
};

it("still allows a SAML provider without either optional SP key", () => {
  const status = probeProviderReadiness({ enabled: true, type: "saml", config }, []);
  assert.equal(status.signInReady, true);
});

it("accepts one public SP certificate or an empty field", () => {
  for (const field of ["signing_cert", "decryption_cert"]) {
    const validate = (value) => validateProviderConfig("saml", { ...config, [field]: value });
    const cert = new X509Certificate(encryption.certPem);
    for (const value of [undefined, null, "", " ", encryption.certPem, cert.raw.toString("base64")]) {
      assert.ok(validate(value).ok);
    }
    for (const value of [false, [], "not a certificate", encryption.keyPem,
      encryption.certPem + signing.certPem, encryption.certPem + encryption.keyPem]) {
      assert.deepEqual(validate(value), { ok: false, errors: [field + "_invalid"] });
    }
  }
});

it("checks stored keys and serves the registered provider's certificates", async (t) => {
  const { SSO_SECRETS_KEYRING, SSO_SECRETS_KEYRING_FILE } = process.env;
  t.after(() => {
    _stopSamlCacheCleanupTimerForTests();
    saml._resetSamlRuntimeForTests();
    removeProviderRuntimeStatus("office");
    _resetKeyringForTests();
    for (const [name, value] of Object.entries({ SSO_SECRETS_KEYRING, SSO_SECRETS_KEYRING_FILE })) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });
  delete process.env.SSO_SECRETS_KEYRING_FILE;
  process.env.SSO_SECRETS_KEYRING = JSON.stringify({
    primary: "test", keys: { test: randomBytes(32).toString("base64") },
  });
  _resetKeyringForTests();
  const id = randomUUID();
  const keys = {
    signing_key: encryptSecret(signing.keyPem, secretAad(id, "signing_key")),
    decryption_key: encryptSecret(encryption.keyPem, secretAad(id, "decryption_key")),
  };
  const pool = {
    async query(sql, params) {
      if (sql.includes("FROM sso_providers")) return { rows: [{ id }] };
      if (sql.includes("FROM sso_provider_secrets")) {
        assert.equal(params[0], id);
        return { rows: [{ encrypted_value: keys[params[1]] }] };
      }
      return { rows: [] };
    },
  };
  const provider = {
    slug: "office", enabled: true, type: "saml", secrets_set: Object.keys(keys),
    config: { ...config, signing_cert: signing.certPem, decryption_cert: encryption.certPem },
    security: { sign_authn_requests: true },
  };
  assert.equal((await runProviderTest(pool, provider)).ok, true);
  const mismatch = await runProviderTest(pool, {
    ...provider, config: { ...provider.config, decryption_cert: signing.certPem },
  });
  assert.equal(mismatch.ok, false);
  assert.match(mismatch.checks.find((check) => !check.ok).detail, /decryption_cert/);
  assert.doesNotMatch(JSON.stringify(mismatch), /PRIVATE KEY|BEGIN CERTIFICATE/);

  const passport = new Passport();
  await saml.setupSamlStrategy(passport, pool, MultiSamlStrategy, {
    loadProviders: async () => [provider],
    logger: { info() {}, warn() {}, error() {} },
  });
  const app = express();
  app.use(saml.samlRoutes(passport, express));
  const server = app.listen(0, "127.0.0.1");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, "listening");
  const response = await fetch("http://127.0.0.1:" + server.address().port + "/auth/saml/office/metadata");
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /^application\/xml/);
  const text = await response.text();
  const contains = (pem) => text.includes(new X509Certificate(pem).raw.toString("base64"));
  assert.ok(contains(signing.certPem));
  assert.ok(contains(encryption.certPem));
  assert.equal(contains(config.cert), false);
  assert.doesNotMatch(text, /PRIVATE KEY/);
});
