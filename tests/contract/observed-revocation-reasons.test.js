import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const contract = require("../../packages/contracts/certops/observed-revocation-reasons.json");
const { normalizeObservedRevocation } = require("../../apps/api/services/certops/observedRevocation");
const { parseRevocationDiagnostics, publicObservedRevocation } = require("../../apps/api/services/certops/observedRevocationDiagnostics");
const { appendDiagnostics } = require("../../packages/agent/src/revocation/diagnostics");

const codes = contract.reasons.map(({ code }) => code);
const agentCodes = contract.reasons.filter(({ reportedBy }) => reportedBy === "agent").map(({ code }) => code);
const at = "2026-01-01T00:30:00Z";
const unknown = { observedRevocationVerdict: "unknown", observedChainStatus: "valid", observedRevocationCheckedAt: "2026-01-01T00:00:00Z" };

test("reason codes are unique, bounded, and grouped for readiness summaries", () => {
  assert.equal(new Set(codes).size, codes.length);
  for (const { code, reportedBy, readiness } of contract.reasons) {
    assert.match(code, /^[a-z][a-z_]{2,63}$/);
    assert.ok(["agent", "control_plane"].includes(reportedBy));
    assert.ok(contract.readinessStates.includes(readiness), code);
  }
  assert.ok(!contract.readinessStates.includes("ready"), "a reason never means healthy");
});

test("the verification helper defines exactly the codes and values that agents report", () => {
  const source = ["diagnostics.go", "check.go"].map((file) => fs.readFileSync(path.join(root, "packages/agent/reference/observed-revocation", file), "utf8")).join("\n");
  const helper = [...source.matchAll(/^\s*Reason\w+\s*=\s*"([a-z_]+)"/gm)].map(([, code]) => code);
  // The agent itself reports a check that the helper could not run.
  assert.deepEqual([...helper, "verification_failed"].sort(), [...agentCodes].sort());
  for (const value of [...contract.endpoint.kinds, ...contract.endpoint.sources, ...contract.endpoint.approvals, ...contract.endpoint.outcomes])
    assert.ok(source.includes(`"${value}"`), value);
});

test("the published API schema lists the same codes", () => {
  const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
  const { schemas } = yaml.load(fs.readFileSync(path.join(root, "packages/contracts/openapi/openapi.yaml"), "utf8")).components;
  assert.deepEqual(schemas.CertOpsManagedCertificate.properties.observedRevocation.properties.reasonCode.enum, codes);
  const { origins, certificateEndpoints } = schemas.CertOpsAgentRevocationOrigins.properties;
  assert.deepEqual(origins.items.properties.outcomes.items.enum, [...contract.endpoint.outcomes, ...agentCodes]);
  assert.deepEqual(certificateEndpoints.items.properties.kind.enum, contract.endpoint.kinds);
  assert.deepEqual(certificateEndpoints.items.properties.source.enum, contract.endpoint.sources);
  assert.deepEqual(certificateEndpoints.items.properties.approval.enum, contract.endpoint.approvals);
});

test("a missing verdict always has a reason and a verdict never does", () => {
  for (const code of agentCodes) assert.equal(normalizeObservedRevocation({ ...unknown, observedRevocationReason: code }, at).reasonCode, code);
  const reason = (metadata) => normalizeObservedRevocation(metadata, at).reasonCode;
  assert.equal(reason(unknown), "reason_not_reported");
  assert.equal(reason({ ...unknown, observedChainStatus: "invalid" }), "chain_untrusted");
  assert.equal(reason({ ...unknown, observedRevocationReason: "invented" }), "reason_not_reported");
  // An agent cannot claim a reason that only the control plane establishes.
  assert.equal(reason({ ...unknown, observedRevocationReason: "monitoring_disabled" }), "reason_not_reported");
  assert.equal(reason({ observedRevocationState: "disabled", observedRevocationReason: "response_stale" }), "monitoring_disabled");
  assert.equal(reason({ observedRevocationState: "not_configured" }), "origins_not_configured");
  assert.equal(reason({ observedRevocationVerdict: "broken" }), "observation_invalid");
  for (const verdict of ["good", "revoked", "issuer_revoked"])
    assert.equal("reasonCode" in normalizeObservedRevocation({ ...unknown, observedRevocationVerdict: verdict, observedRevocationValidUntil: "2026-01-01T01:00:00Z", observedRevocationReason: "response_stale" }, at), false);
});

test("addresses survive the agent encoding and stay out of certificate projections", () => {
  const endpoint = { url: "http://pki.example/ca.crl", origin: "http://pki.example", kind: "crl", source: "leaf", ca: "Example CA", approval: "not_approved", outcome: "origin_not_allowed" };
  const metadata = [];
  appendDiagnostics(metadata, { reason: "origin_not_allowed", endpoints: [endpoint], endpointCount: 4 }, { approvedOriginCount: 2 });
  const wire = { ...unknown, ...Object.fromEntries(metadata.map(({ name, value }) => [name, value])) };
  assert.deepEqual(parseRevocationDiagnostics(wire), { approvedOriginCount: 2, endpointCount: 4, endpoints: [endpoint] });
  const stored = normalizeObservedRevocation(wire, at);
  const shown = publicObservedRevocation({ ...stored, lastVerified: { verdict: "good", diagnostics: stored.diagnostics } });
  assert.equal(shown.reasonCode, "origin_not_allowed");
  assert.ok(!JSON.stringify(shown).includes("pki.example"));
  // Rows stored before agents reported a reason still explain themselves.
  assert.equal(publicObservedRevocation({ verdict: "disabled" }).reasonCode, "monitoring_disabled");
  assert.equal(publicObservedRevocation(null), null);
});
