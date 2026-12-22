"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const contract = require("../../../contracts/certops/observed-revocation-reasons.json");
const { parseDiagnostics, appendDiagnostics, MAX_REPORTED_ENDPOINTS } = require("./diagnostics");

const endpoint = (over = {}) => ({ url: "http://pki.example/ca.crl", origin: "http://pki.example", kind: "crl", source: "leaf", ca: "Example CA", approval: "not_approved", outcome: "origin_not_allowed", ...over });

test("accepts every published value and drops malformed diagnostics", () => {
  for (const { code } of contract.reasons) assert.equal(parseDiagnostics({ reason: code }).reason, code);
  for (const [field, allowed] of [["kind", contract.endpoint.kinds], ["source", contract.endpoint.sources], ["approval", contract.endpoint.approvals], ["outcome", contract.endpoint.outcomes]]) {
    for (const value of allowed) assert.equal(parseDiagnostics({ endpoints: [endpoint({ [field]: value })] }).endpoints.length, 1);
    assert.equal(parseDiagnostics({ endpoints: [endpoint({ [field]: "<b>other</b>" })] }).endpoints.length, 0);
  }
  assert.deepEqual(parseDiagnostics({ reason: "Not A Code", endpoints: [null, "x", {}, endpoint({ url: "" })], endpointCount: -4 }), { endpoints: [], endpointCount: 0 });
  assert.deepEqual(parseDiagnostics(null), { endpoints: [], endpointCount: 0 });
});

test("stays inside the evidence limits and reports the addresses that need a decision first", () => {
  const long = (i) => endpoint({ url: `http://pki-${i}.example/${"p".repeat(480)}`, origin: `http://pki-${i}.example`, ca: "\"\\é".repeat(40), approval: i === 11 ? "not_approved" : "approved", outcome: i === 11 ? "origin_not_allowed" : "answered" });
  const metadata = Array.from({ length: 24 }, (_, i) => ({ name: `binding${i}`, value: "x" }));
  appendDiagnostics(metadata, { reason: "origin_not_allowed", endpoints: Array.from({ length: 12 }, (_, i) => long(i)), endpointCount: 30 }, { approvedOriginCount: 11 });
  assert.equal(metadata.length, 32);
  assert.ok(metadata.every(({ value }) => value.length <= 512));
  const entries = metadata.filter(({ name }) => name.startsWith("observedRevocationEndpoint")).map(({ value }) => JSON.parse(value));
  assert.equal(entries[0].o, "http://pki-11.example");
  assert.equal(JSON.parse(metadata.find(({ name }) => name === "observedRevocationPolicy").value).endpoints, 30);
  const roomy = [];
  appendDiagnostics(roomy, { endpoints: Array.from({ length: 12 }, (_, i) => long(i)), endpointCount: 12 });
  assert.equal(roomy.length, MAX_REPORTED_ENDPOINTS + 1);
  const full = Array.from({ length: 32 }, () => ({ name: "n", value: "v" }));
  appendDiagnostics(full, { reason: "origin_not_allowed", endpoints: [endpoint()], endpointCount: 1 });
  assert.equal(full.length, 32);
});

test("an address that looks like key material cannot block the observation", () => {
  const metadata = [];
  appendDiagnostics(metadata, { endpoints: [endpoint({ ca: "-----BEGIN PRIVATE KEY-----" }), endpoint()], endpointCount: 2 });
  assert.deepEqual(metadata.map(({ name }) => name), ["observedRevocationPolicy", "observedRevocationEndpoint1"]);
});
