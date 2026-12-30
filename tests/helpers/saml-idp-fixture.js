"use strict";

/**
 * Identity provider that signs one assertion per call with a key created for the
 * test run. The XML is written in exclusive canonical form, so that node:crypto
 * alone can produce its digest and signature.
 */

const {
  createHash,
  createSign,
  generateKeyPairSync,
  randomUUID,
} = require("node:crypto");

const DSIG = "http://www.w3.org/2000/09/xmldsig#";
const EXCLUSIVE_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol";

// Use the XML implementations pinned by node-saml for the encrypted test case.
const { createRequire } = require("node:module");
const api = createRequire(require.resolve("../../apps/api/package.json"));
const passport = createRequire(api.resolve("@node-saml/passport-saml"));
const saml = createRequire(passport.resolve("@node-saml/node-saml"));
const encrypt = require("node:util").promisify(saml("xml-encryption").encrypt);
const { SignedXml } = saml("xml-crypto");

function signatureOf(element, id, privateKey) {
  const digest = createHash("sha256").update(element).digest("base64");
  const signedInfo = (namespace) =>
    `<ds:SignedInfo${namespace}>` +
    `<ds:CanonicalizationMethod Algorithm="${EXCLUSIVE_C14N}"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${id}"><ds:Transforms>` +
    `<ds:Transform Algorithm="${DSIG}enveloped-signature"></ds:Transform>` +
    `<ds:Transform Algorithm="${EXCLUSIVE_C14N}"></ds:Transform></ds:Transforms>` +
    `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>` +
    `<ds:DigestValue>${digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const value = createSign("RSA-SHA256")
    .update(signedInfo(` xmlns:ds="${DSIG}"`))
    .sign(privateKey, "base64");
  return `<ds:Signature xmlns:ds="${DSIG}">${signedInfo("")}<ds:SignatureValue>${value}</ds:SignatureValue></ds:Signature>`;
}

function createSamlIdp(issuer) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  /** Base64 SAMLResponse. Leave out `inResponseTo` for an unsolicited answer. */
  function answer({ nameId, audience, callbackUrl, inResponseTo, assertionIssuer = issuer }) {
    const id = "_" + randomUUID();
    const at = (offsetMs) => new Date(Date.now() + offsetMs).toISOString();
    const reply = inResponseTo ? ` InResponseTo="${inResponseTo}"` : "";
    const start = `<saml:Assertion xmlns:saml="${SAML}" ID="${id}" IssueInstant="${at(0)}" Version="2.0">` +
      `<saml:Issuer>${assertionIssuer}</saml:Issuer>`;
    const rest = `<saml:Subject><saml:NameID>${nameId}</saml:NameID>` +
      `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
      `<saml:SubjectConfirmationData${reply} NotOnOrAfter="${at(60_000)}" Recipient="${callbackUrl}"></saml:SubjectConfirmationData>` +
      `</saml:SubjectConfirmation></saml:Subject>` +
      `<saml:Conditions NotBefore="${at(-60_000)}" NotOnOrAfter="${at(60_000)}"><saml:AudienceRestriction>` +
      `<saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
      `<saml:AuthnStatement AuthnInstant="${at(0)}"><saml:AuthnContext>` +
      `<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef>` +
      `</saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`;
    const assertion = start + signatureOf(start + rest, id, privateKey) + rest;
    return Buffer.from(
      `<samlp:Response xmlns:samlp="${SAMLP}" ID="_${randomUUID()}"${reply} IssueInstant="${at(0)}" Version="2.0">` +
      `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>` +
      `${assertion}</samlp:Response>`,
    ).toString("base64");
  }

  async function encryptedAnswer(settings, certificate, signResponse = true) {
    const response = Buffer.from(answer(settings), "base64").toString();
    const assertion = response.match(/<saml:Assertion [\s\S]+<\/saml:Assertion>/)[0];
    const encrypted = await encrypt(assertion, {
      rsa_pub: certificate,
      pem: certificate,
      encryptionAlgorithm: "http://www.w3.org/2009/xmlenc11#aes256-gcm",
      keyEncryptionAlgorithm: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
      keyEncryptionDigest: "sha256",
    });
    const xml = response.replace(assertion,
      '<saml:EncryptedAssertion xmlns:saml="' + SAML + '">' + encrypted + "</saml:EncryptedAssertion>");
    if (!signResponse) return Buffer.from(xml).toString("base64");
    const signature = new SignedXml({
      privateKey,
      signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
      canonicalizationAlgorithm: EXCLUSIVE_C14N,
    });
    signature.addReference({
      xpath: "/*[local-name()='Response']",
      digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
      transforms: [DSIG + "enveloped-signature", EXCLUSIVE_C14N],
    });
    signature.computeSignature(xml, {
      location: { reference: "/*[local-name()='Response']", action: "prepend" },
    });
    return Buffer.from(signature.getSignedXml()).toString("base64");
  }

  return { issuer, publicKey, privateKey, answer, encryptedAnswer };
}

module.exports = { createSamlIdp };
