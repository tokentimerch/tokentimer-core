"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  buildSamlOptions,
  normalizeInResponseToMode,
} = require("../../apps/api/sso/saml-options.js");

const cacheProvider = { ttlMs: 1000 };
const required = {
  entryPoint: "https://idp.example.test/saml",
  issuer: "https://sp.example.test/saml",
  callbackUrl: "https://sp.example.test/auth/saml/acme/callback",
  idpCerts: ["current certificate"],
  clockSkewSec: 120,
  cacheProvider,
};

describe("SAML options", () => {
  it("checks assertions strictly by default and leaves optional settings out", () => {
    assert.deepStrictEqual(buildSamlOptions(required), {
      entryPoint: required.entryPoint,
      issuer: required.issuer,
      callbackUrl: required.callbackUrl,
      idpCert: "current certificate",
      authnRequestBinding: "HTTP-Redirect",
      skipRequestCompression: false,
      wantAssertionsSigned: true,
      wantAuthnResponseSigned: false,
      acceptedClockSkewMs: 120_000,
      validateInResponseTo: "always",
      audience: required.issuer,
      cacheProvider,
    });
  });

  it("passes on every setting of the connection", () => {
    assert.deepStrictEqual(buildSamlOptions({
      ...required,
      idpCerts: ["current certificate", "next certificate"],
      idpIssuer: "https://idp.example.test/metadata",
      audience: "custom-audience",
      authnRequestBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
      nameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
      wantAuthnResponseSigned: true,
      validateInResponseTo: "ifPresent",
      decryptionKey: "decryption key",
      signAuthnRequests: true,
      signingKey: "signing key",
      signingCert: "signing certificate",
      signatureAlgorithm: "sha512",
    }), {
      entryPoint: required.entryPoint,
      issuer: required.issuer,
      callbackUrl: required.callbackUrl,
      idpCert: ["current certificate", "next certificate"],
      idpIssuer: "https://idp.example.test/metadata",
      authnRequestBinding: "HTTP-POST",
      skipRequestCompression: true,
      wantAssertionsSigned: true,
      wantAuthnResponseSigned: true,
      acceptedClockSkewMs: 120_000,
      validateInResponseTo: "ifPresent",
      audience: "custom-audience",
      cacheProvider,
      identifierFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
      decryptionPvk: "decryption key",
      privateKey: "signing key",
      publicCert: "signing certificate",
      signatureAlgorithm: "sha512",
    });
  });

  it("reads an unknown InResponseTo mode as always", () => {
    for (const value of [undefined, null, "", "off", "false", "nevermore"]) {
      assert.equal(normalizeInResponseToMode(value), "always");
    }
    assert.equal(normalizeInResponseToMode(" Never "), "never");
    assert.equal(normalizeInResponseToMode("IFPRESENT"), "ifPresent");
  });

  it("needs the shared cache unless InResponseTo is never checked", () => {
    for (const validateInResponseTo of [undefined, "always", "ifPresent"]) {
      assert.throws(
        () => buildSamlOptions({ ...required, cacheProvider: undefined, validateInResponseTo }),
        /InResponseTo cache is required/,
      );
    }
    const options = buildSamlOptions({ ...required, validateInResponseTo: "never" });
    assert.equal("cacheProvider" in options, false);
  });

  it("needs a usable clock skew, because expiry checks depend on it", () => {
    for (const clockSkewSec of [undefined, null, Number.NaN, Infinity, -1, "60"]) {
      assert.throws(() => buildSamlOptions({ ...required, clockSkewSec }), /clockSkewSec/);
    }
    assert.equal(buildSamlOptions({ ...required, clockSkewSec: 0 }).acceptedClockSkewMs, 0);
  });

  it("refuses to sign requests without a key", () => {
    assert.throws(
      () => buildSamlOptions({ ...required, signAuthnRequests: true }),
      { code: "signing_key_missing" },
    );
    const options = buildSamlOptions({ ...required, signingKey: "unused key" });
    assert.equal("privateKey" in options, false);
  });
});
