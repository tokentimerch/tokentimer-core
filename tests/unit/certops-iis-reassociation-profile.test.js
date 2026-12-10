"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { profileForExplicitIisReassociation, reassociateWindowsStore, listIisReassociationCandidates, EXPLICIT_IP_REASSOCIATION_REFUSED } = require("../../apps/api/services/certops/windowsStoreReassociation");

function profile() {
  return { target: { type: "windows-iis", reference: "app.example", store: "My",
    binding: { site: "Default Web Site", port: 443, sniHost: null } },
  deploymentTargets: [{ type: "windows-iis", reference: "app.example", store: "My",
    binding: { site: "Default Web Site", port: 443, sniHost: null } }] };
}

test("explicit IIS reassociation updates both targets without mutating the source profile", () => {
  const original = profile();
  const updated = profileForExplicitIisReassociation(original, "192.0.2.10");
  assert.equal(updated.target.binding.address, "192.0.2.10");
  assert.equal(updated.deploymentTargets[0].binding.address, "192.0.2.10");
  assert.equal(original.target.binding.address, undefined);
  assert.equal(profileForExplicitIisReassociation({ target: original.target }, "2001:db8::1").target.binding.address, "2001:db8::1");
});

test("explicit IIS reassociation rejects ambiguous targets and non-concrete addresses", () => {
  for (const address of ["*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0", "fe80::1%3", "example.com"]) {
    assert.throws(() => profileForExplicitIisReassociation(profile(), address), { code: "CERTOPS_WINDOWS_REASSOCIATION_REFUSED" });
  }
  const duplicate = profile();
  duplicate.deploymentTargets.push(structuredClone(duplicate.deploymentTargets[0]));
  assert.throws(() => profileForExplicitIisReassociation(duplicate, "192.0.2.10"), { code: "CERTOPS_WINDOWS_REASSOCIATION_REFUSED" });
  const mismatched = profile();
  mismatched.deploymentTargets[0].binding.port = 444;
  assert.throws(() => profileForExplicitIisReassociation(mismatched, "192.0.2.10"), { code: "CERTOPS_WINDOWS_REASSOCIATION_REFUSED" });
  const sni = profile();
  sni.target.binding.sniHost = "app.example";
  assert.throws(() => profileForExplicitIisReassociation(sni, "192.0.2.10"), { code: "CERTOPS_WINDOWS_REASSOCIATION_REFUSED" });
});

test("explicit-IP reassociation is rejected before any database work", async () => {
  let connected = false;
  await assert.rejects(() => reassociateWindowsStore({
    dbPool: { connect: async () => { connected = true; throw new Error("connected"); } },
    expectedAddress: "192.0.2.10",
  }), (error) => {
    assert.equal(error.code, "CERTOPS_WINDOWS_REASSOCIATION_REFUSED");
    assert.equal(error.message, EXPLICIT_IP_REASSOCIATION_REFUSED);
    return true;
  });
  assert.equal(connected, false);
});

test("candidate list does not offer an explicit-IP move", async () => {
  const id = "12345678-1234-1234-1234-123456789abc";
  const shared = { legacy_period_id: "lp", agent_id: "ag", dns_name: "app.example", current_period_id: "cp",
    fingerprint_sha256: "ab", hostname: "host", windows_site: "Site", windows_port: 443, windows_sni_host: null,
    captured_at: "2026-01-01T00:00:00.000Z" };
  const client = { query: async () => ({ rows: [
    { ...shared, legacy_ref: "agent/host/windows_store/LocalMachine/My/name", target_metadata: {}, current_id: "store" },
    { ...shared, legacy_ref: "agent/host/iis_binding/Site:443", target_metadata: { boundAddress: "192.0.2.10", keyPresent: true }, current_id: "explicit" },
  ] }) };
  const items = await listIisReassociationCandidates({ client, workspaceId: id, legacyId: id });
  assert.deepEqual(items.map((item) => item.currentId), ["store"]);
  assert.equal(items[0].expectedAddress, undefined);
});

test("reassociation keeps the existing automation flag instead of forcing it on", () => {
  const source = fs.readFileSync(require.resolve("../../apps/api/services/certops/windowsStoreReassociation.js"), "utf8");
  assert.match(source, /automationEnabled: old\.automation_enabled === true/);
  assert.doesNotMatch(source, /automationEnabled:\s*true/);
});
