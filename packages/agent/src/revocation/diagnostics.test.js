"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const contract = require("../../../contracts/certops/observed-revocation-reasons.json");
const { buildMetadataEntry } = require("../evidence");
const { parseDiagnostics, appendDiagnostics, MAX_REPORTED_ENDPOINTS } = require("./diagnostics");

const endpoint = (over = {}) => ({ url: "http://pki.example/ca.crl", origin: "http://pki.example", kind: "crl", source: "leaf", ca: "Example CA", approval: "not_approved", outcome: "origin_not_allowed", ...over });

test("accepts every published value and drops malformed diagnostics", () => {
  for (const { code } of contract.reasons) assert.equal(parseDiagnostics({ reason: code }).reason, code);
  for (const [field, allowed] of [["kind", contract.endpoint.kinds], ["source", contract.endpoint.sources], ["approval", contract.endpoint.approvals], ["outcome", contract.endpoint.outcomes]]) {
    for (const value of allowed) assert.equal(parseDiagnostics({ endpoints: [endpoint({ [field]: value })], endpointCount: 1 }).endpoints.length, 1);
    assert.equal(parseDiagnostics({ endpoints: [endpoint({ [field]: "<b>other</b>" })], endpointCount: 1 }).endpoints.length, 0);
  }
  assert.deepEqual(parseDiagnostics({ reason: "Not A Code", endpoints: [null, "x", {}, endpoint({ url: "" })], endpointCount: 0 }), { endpoints: [], endpointCount: 0 });
});

test("keeps addresses that are not known apart from no address", () => {
  for (const result of [null, {}, { endpoints: [endpoint()] }, { endpointCount: -4 }, { endpointCount: "2" }]) assert.deepEqual(parseDiagnostics(result), {});
  const policy = (diagnostics) => { const metadata = []; appendDiagnostics(metadata, diagnostics, { approvedOriginCount: 3 }); return metadata.map(({ value }) => JSON.parse(value)); };
  assert.deepEqual(policy(parseDiagnostics({ endpointCount: 0 })), [{ v: 1, origins: 3, endpoints: 0 }]);
  assert.deepEqual(policy(parseDiagnostics({})), [{ v: 1, origins: 3 }]);
});

test("never cuts a character in half", () => {
  const wide = "a".repeat(127) + "\u{1F600}".repeat(200);
  const { endpoints } = parseDiagnostics({ endpoints: [endpoint({ ca: wide, url: `http://pki.example/${"\u{1F600}".repeat(400)}` })], endpointCount: 1 });
  assert.equal(endpoints[0].ca, "a".repeat(127));
  const metadata = [];
  appendDiagnostics(metadata, { endpoints, endpointCount: 1 });
  for (const { value } of metadata) assert.ok(value.isWellFormed() && !/\\ud[89a-f]/i.test(value), value);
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

test("an address that looks like it holds a secret keeps its origin", () => {
  const sent = (over) => {
    const metadata = [];
    appendDiagnostics(metadata, { endpoints: [endpoint(over)], endpointCount: 1 });
    return metadata.slice(1).map(({ name, value }) => buildMetadataEntry(name, value).value);
  };
  const urls = ["http://pki.example/ca.crl?token=abc", "http://pki.example/password=hunter2/ca.crl", "http://pki.example/Cookie: a"];
  for (let length = 300; length < 480; length += 1) urls.push(`http://pki.example/${"p".repeat(length)}/token=a`);
  for (const url of urls) {
    const [value] = sent({ url });
    assert.ok(value.length <= 512, url);
    const { u, o, c } = JSON.parse(value);
    assert.deepEqual([o, c, u.includes("token=") || u.includes("hunter2")], ["http://pki.example", "Example CA", false]);
  }
  assert.deepEqual(sent({ ca: "password=x" }).map((value) => { const { u, o, c } = JSON.parse(value); return [u, o, c]; }), [["http://pki.example", "http://pki.example", ""]]);
  assert.deepEqual(sent({ url: "ldap://pki.example/token=a", origin: "", approval: "unsupported" }), []);
});

test("an address that looks like key material cannot block the observation", () => {
  const metadata = [];
  appendDiagnostics(metadata, { endpoints: [endpoint({ ca: "-----BEGIN PRIVATE KEY-----" }), endpoint()], endpointCount: 2 });
  assert.deepEqual(metadata.map(({ name }) => name), ["observedRevocationPolicy", "observedRevocationEndpoint1"]);
});
