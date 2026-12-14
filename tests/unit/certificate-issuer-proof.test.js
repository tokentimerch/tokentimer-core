"use strict";
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const { _test } = require("../../apps/api/services/certops/certificateSecurity");
const verifyFixtures = path.resolve(__dirname, "../../packages/agent/src/verify/fixtures");
const ca = readFileSync(path.join(verifyFixtures, "ca.crt.pem"), "utf8");
const leaf = readFileSync(path.join(verifyFixtures, "leaf.crt.pem"), "utf8");
const other = readFileSync(path.join(verifyFixtures, "selfsigned.crt.pem"), "utf8");
describe("issuing certificate proof", () => {
  it("recognizes the certificate that signed the subject", () => {
    assert.equal(_test.certificateIssuedBy(leaf, ca), true);
    assert.equal(_test.certificateIssuedBy(leaf, other), false);
    assert.equal(_test.certificateIssuedBy(ca, ca), false);
  });
  it("requires an issuer signature even when the metadata check agrees", (t) => {
    const metadataCheck = t.mock.method(X509Certificate.prototype, "checkIssued", () => true);
    assert.equal(_test.certificateIssuedBy(leaf, other), false);
    assert.equal(metadataCheck.mock.callCount(), 1);
  });
  it("does not treat an unreadable certificate as issued", () => {
    assert.equal(_test.certificateIssuedBy("not a certificate", ca), false);
  });
});
