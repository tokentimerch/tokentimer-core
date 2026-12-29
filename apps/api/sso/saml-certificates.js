"use strict";

const { createPrivateKey, X509Certificate } = require("node:crypto");

// Public provider configuration can be returned to administrators and exported.
// Accept exactly one certificate, never a key or a PEM bundle with extra data.
function readSamlCertificate(value) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  const pem = /^-----BEGIN CERTIFICATE-----([\s\S]+)-----END CERTIFICATE-----$/.exec(text);
  const base64 = (pem ? pem[1] : text).replace(/\s/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) return null;
  try {
    const certificate = new X509Certificate(Buffer.from(base64, "base64"));
    return certificate.raw.toString("base64") === base64 ? certificate : null;
  } catch {
    return null;
  }
}

function matchesKey(certificate, key) {
  if (!certificate || !key) return false;
  try {
    if (key.includes("-----BEGIN")) {
      return certificate.checkPrivateKey(createPrivateKey(key));
    }
    // node-saml also accepts Base64 DER private keys.
    const der = Buffer.from(key, "base64");
    for (const type of ["pkcs8", "pkcs1"]) {
      try {
        return certificate.checkPrivateKey(createPrivateKey({ key: der, type, format: "der" }));
      } catch {
        // Try the other supported encoding.
      }
    }
  } catch {
    return false;
  }
  return false;
}

function samlMetadataCertificates({ privateKey, publicCert, decryptionPvk, decryptionCert }) {
  const signing = privateKey && readSamlCertificate(publicCert);
  if (privateKey && !matchesKey(signing, privateKey)) {
    return { error: "Set signing_cert to the public certificate matching the SP signing key." };
  }
  const encryption = decryptionCert && readSamlCertificate(decryptionCert);
  if (decryptionCert && !matchesKey(encryption, decryptionPvk)) {
    return { error: "Set decryption_cert to the public certificate matching the SP decryption key or leave it blank for manual IdP setup." };
  }
  if (signing && encryption && signing.publicKey.equals(encryption.publicKey)) {
    return { error: "Use separate keys for SAML signing and encryption." };
  }
  return {
    signingCert: signing ? signing.toString() : null,
    decryptionCert: encryption ? encryption.toString() : null,
  };
}

module.exports = { readSamlCertificate, samlMetadataCertificates };
