"use strict";

// Scenario B check for observed revocation: the observations written by the PR
// agent must pass the published 0.23.0 protocol schema and the published 0.23.0
// observation normalizer, with the verdict kept. Usage:
//   node scripts/qualify-1137-revocation-compat.js <v0.23.0 agent-protocol.schema.json> <v0.23.0 observedRevocation.js>
// Inputs come from `git show v0.23.0:<path>`. No network access is made.

const fs = require("node:fs");
const path = require("node:path");
const Ajv = require("ajv");
const { enrichObservedItems, createScanChecker } = require("../packages/agent/src/revocation/observation");

const [schemaPath, normalizerPath] = process.argv.slice(2);
if (!schemaPath || !normalizerPath) {
  console.error("usage: node scripts/qualify-1137-revocation-compat.js <agent-protocol.schema.json> <observedRevocation.js>");
  process.exit(2);
}
const protocol = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
const { normalizeObservedRevocation } = require(path.resolve(normalizerPath));
const entrySchema = protocol.definitions?.publicMetadataEntry;
if (!entrySchema) throw new Error("publicMetadataEntry not found in the 0.23.0 schema");
const ajv = new Ajv({ strict: false, allErrors: true });
const validateEntry = ajv.compile({ ...entrySchema, definitions: protocol.definitions });

const longUrl = (n) => `http://pki-${n}.example.net/` + "segment/".repeat(70) + `ca-${n}.crl`;
const endpoint = (n, over = {}) => ({
  url: longUrl(n), origin: `http://pki-${n}.example.net`, kind: "crl", source: "leaf",
  ca: "Example Intermediate CA With A Long Descriptive Name", approval: "not_approved", outcome: "origin_not_allowed", ...over,
});
const others = (count) => Array.from({ length: count }, (_, i) => ({ name: `observedOther${i + 1}`, value: `v${i}` }));
const CHECKED = "2026-01-01T00:00:00Z", VALID = "2026-01-01T01:00:00Z";
const NOW = Date.parse("2026-01-01T00:30:00Z");

const scenarios = [
  { name: "good-no-endpoints", others: 3, result: { verdict: "good", chainStatus: "valid", checkedAt: CHECKED, validUntil: VALID, endpoints: [], endpointCount: 0 } },
  { name: "revoked-8-long-endpoints", others: 20, result: { verdict: "revoked", chainStatus: "valid", checkedAt: CHECKED, validUntil: VALID, endpoints: Array.from({ length: 8 }, (_, i) => endpoint(i + 1, { approval: "approved", outcome: "answered" })), endpointCount: 8 } },
  { name: "unknown-reason-40-endpoints-28-others", others: 28, result: { verdict: "unknown", chainStatus: "valid", checkedAt: CHECKED, reason: "responder_unreachable", endpoints: Array.from({ length: 40 }, (_, i) => endpoint(i + 1)), endpointCount: 40 } },
  { name: "issuer_revoked-24-others-room-for-3-endpoints", others: 24, result: { verdict: "issuer_revoked", chainStatus: "valid", checkedAt: CHECKED, validUntil: VALID, revokedIssuerFingerprintSha256: "a".repeat(64), endpoints: [endpoint(1)], endpointCount: 1 } },
];

async function main() {
let failures = 0;
const results = [];
for (const scenario of scenarios) {
  const item = { fingerprintSha256: "b".repeat(64), metadata: others(scenario.others) };
  const check = async () => scenario.result;
  const checker = await createScanChecker({ enabled: true, allowedOrigins: ["http://pki-1.example.net"] }, {
    load: async () => ({ roots: [], intermediates: [] }), check,
    inspect: async () => ({ endpoints: scenario.result.endpoints, endpointCount: scenario.result.endpointCount }),
  });
  // Feed the same checker the scan uses, which keeps the real metadata packing.
  await enrichObservedItems([{ certificatePem: "public", item }], checker, { now: () => NOW });
  const metadata = item.metadata;
  const names = metadata.map((m) => m.name);
  const schemaErrors = metadata.filter((m) => !validateEntry(m)).map((m) => m.name);
  const longest = Math.max(...metadata.map((m) => String(m.value).length));
  const dupes = names.length - new Set(names).size;
  const map = Object.fromEntries(metadata.map(({ name, value }) => [name, value]));
  // Same mapping the 0.23.0 controller applies to client metadata.
  const normalized = normalizeObservedRevocation(map, new Date(Date.parse(CHECKED) + 60000).toISOString());
  const verdictKept = normalized && normalized.verdict === scenario.result.verdict;
  const ok = schemaErrors.length === 0 && metadata.length <= 32 && longest <= 512 && dupes === 0 && verdictKept;
  if (!ok) failures++;
  const row = {
    scenario: scenario.name, entries: metadata.length, maxEntries: 32, longestValue: longest,
    endpointEntries: names.filter((n) => /^observedRevocationEndpoint\d+$/.test(n)).length,
    reasonEntry: names.includes("observedRevocationReason"), policyEntry: names.includes("observedRevocationPolicy"),
    schemaRejected: schemaErrors, duplicateNames: dupes,
    v023Verdict: normalized ? normalized.verdict : null, expectedVerdict: scenario.result.verdict, ok,
  };
  results.push(row);
  console.log(`RESULT ${JSON.stringify(row)}`);
}
console.log(`SUMMARY ${JSON.stringify({ scenarios: results.length, failures })}`);
if (failures) process.exit(1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
