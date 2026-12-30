"use strict";

/**
 * node-saml options of one SAML connection, from values the caller has already
 * resolved. Pure: no environment, storage, secret or network access.
 */

/** Anything unknown means "always", the strictest mode. */
function normalizeInResponseToMode(value) {
  const mode = String(value || "").trim().toLowerCase();
  if (mode === "never") return "never";
  return mode === "ifpresent" ? "ifPresent" : "always";
}

/**
 * @param {object} settings
 * @param {string} settings.entryPoint IdP sign-in URL
 * @param {string} settings.issuer SP entity ID
 * @param {string} settings.callbackUrl
 * @param {string[]} settings.idpCerts More than one during a certificate rollover
 * @param {string} [settings.idpIssuer] IdP entity ID to require; not checked when absent
 * @param {string} [settings.audience] Defaults to the SP entity ID
 * @param {string} [settings.authnRequestBinding] "HTTP-POST", its URN, or redirect
 * @param {string} [settings.nameIdFormat]
 * @param {boolean} [settings.wantAuthnResponseSigned] Assertions must always be signed
 * @param {number} settings.clockSkewSec
 * @param {string} [settings.validateInResponseTo] "always" (default), "ifPresent" or
 *   "never". The last two accept answers nobody asked for, and such an answer can be replayed.
 * @param {object} [settings.cacheProvider] Required unless InResponseTo is never checked.
 *   Keep connections apart in it, as createPostgresSamlCacheProvider does: an answer meant
 *   for one could otherwise be used on another that trusts the same IdP key.
 * @param {string} [settings.decryptionKey] Requires a signed response before decryption.
 * @param {string} [settings.decryptionCert] Public SP certificate to advertise for encryption.
 * @param {boolean} [settings.signAuthnRequests] Requires `signingKey`
 * @param {string} [settings.signingKey]
 * @param {string} [settings.signingCert]
 * @param {string} [settings.signatureAlgorithm]
 */
function buildSamlOptions(settings) {
  const usesHttpPost = settings.authnRequestBinding === "HTTP-POST" ||
    settings.authnRequestBinding === "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
  const validateInResponseTo = normalizeInResponseToMode(settings.validateInResponseTo);
  // node-saml compares dates with this number: NaN would accept expired answers.
  if (!Number.isFinite(settings.clockSkewSec) || settings.clockSkewSec < 0) {
    throw new TypeError("SAML clockSkewSec must be zero or more seconds.");
  }

  const options = {
    entryPoint: settings.entryPoint,
    issuer: settings.issuer,
    callbackUrl: settings.callbackUrl,
    idpCert: settings.idpCerts.length > 1 ? settings.idpCerts : settings.idpCerts[0],
    authnRequestBinding: usesHttpPost ? "HTTP-POST" : "HTTP-Redirect",
    skipRequestCompression: usesHttpPost,
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: Boolean(settings.decryptionKey || settings.wantAuthnResponseSigned),
    acceptedClockSkewMs: settings.clockSkewSec * 1000,
    validateInResponseTo,
    audience: settings.audience || settings.issuer,
  };
  if (validateInResponseTo !== "never") {
    // node-saml would fall back to a cache that replicas do not share and that
    // is not tied to a browser.
    if (!settings.cacheProvider) {
      throw new Error(
        `SAML InResponseTo cache is required (validateInResponseTo=${validateInResponseTo}).`,
      );
    }
    options.cacheProvider = settings.cacheProvider;
  }
  if (settings.idpIssuer) options.idpIssuer = settings.idpIssuer;
  if (settings.nameIdFormat) options.identifierFormat = settings.nameIdFormat;
  if (settings.decryptionKey) options.decryptionPvk = settings.decryptionKey;
  if (settings.decryptionCert) options.decryptionCert = settings.decryptionCert;
  if (settings.signAuthnRequests) {
    if (!settings.signingKey) {
      const err = new Error("signing_key_missing");
      err.code = "signing_key_missing";
      throw err;
    }
    options.privateKey = settings.signingKey;
    options.signatureAlgorithm = settings.signatureAlgorithm;
    if (settings.signingCert) options.publicCert = settings.signingCert;
  }
  return options;
}

module.exports = { buildSamlOptions, normalizeInResponseToMode };
