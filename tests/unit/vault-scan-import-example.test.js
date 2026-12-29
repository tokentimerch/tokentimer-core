"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { scanAndImport } = require("../../examples/ci/vault-scan-import.cjs");

const env = {
  TOKENTIMER_URL: "https://inventory.example.test",
  TOKENTIMER_AUTOMATION_TOKEN: "fake-automation-secret",
  VAULT_ADDR: "https://vault.example.test",
  VAULT_TOKEN: "fake-vault-secret",
  VAULT_MOUNTS: "secret, pki/",
};
const scan = {
  scan_id: "fixture-scan",
  summary: [{ mount: "secret/", complete: true }, { mount: "pki/", complete: true }],
  items: [{ name: "fixture item" }],
};

function fake(...results) {
  const calls = [];
  return { calls, request: async (url, config) => {
    calls.push({ path: url.pathname, config, body: JSON.parse(config.body) });
    assert.ok(results.length, "Unexpected request");
    const [body, status] = results.shift();
    return Response.json(body, { status });
  } };
}

test("Vault example scans then imports with no cookies or cleanup", async () => {
  const { calls, request } = fake([scan, 200], [{ error_count: 0 }, 201]);
  assert.equal(await scanAndImport(env, request), "Vault scan and import complete");
  assert.deepEqual(calls.map(({ path }) => path), [
    "/api/v1/integrations/vault/scan", "/api/v1/integrations/vault/import",
  ]);
  assert.deepEqual(calls[1].body, { scan_id: scan.scan_id, items: scan.items });
  assert.equal(calls[0].body.token, env.VAULT_TOKEN);
  for (const call of calls) {
    assert.equal(call.config.headers.authorization, `Bearer ${env.TOKENTIMER_AUTOMATION_TOKEN}`);
    assert.equal(call.config.headers.cookie, undefined);
    assert.equal(call.config.redirect, "error");
  }
});

test("Vault example refuses incomplete and unpersisted scans, and handles an empty complete scan", async () => {
  for (const response of [
    { ...scan, summary: [{ mount: "secret/", complete: true }] },
    { ...scan, summary: [{ mount: "secret/", complete: false }, scan.summary[1]] },
    { ...scan, scan_id: undefined },
  ]) {
    const { calls, request } = fake([response, 200]);
    await assert.rejects(scanAndImport(env, request), /incomplete/);
    assert.equal(calls.length, 1);
  }
  const { calls, request } = fake([{ ...scan, items: [] }, 200]);
  assert.match(await scanAndImport(env, request), /no items/);
  assert.equal(calls.length, 1);
});

test("Vault example does not echo secrets on HTTP, transport, or item failure", async () => {
  const secretError = { error: env.VAULT_TOKEN, error_count: 1 };
  for (const [responses, expected] of [
    [[[secretError, 403]], "Vault scan failed (HTTP 403)"],
    [[[scan, 200], [secretError, 502]], "Vault import failed (HTTP 502)"],
    [[[scan, 200], [secretError, 201]], "Vault import reported item errors or an invalid result"],
  ]) {
    await assert.rejects(scanAndImport(env, fake(...responses).request), { message: expected });
  }
  await assert.rejects(scanAndImport(env, async () => { throw new Error(env.TOKENTIMER_AUTOMATION_TOKEN); }),
    { message: "Vault scan request failed" });
});

test("Vault example reports known scan refusals without echoing response data", async () => {
  for (const [status, detail, hint] of [
    [400, { code: "INTEGRATION_PRIVATE_ADDRESS_BLOCKED" }, "INTEGRATION_ALLOW_PRIVATE_IPS"],
    [400, { code: "INTEGRATION_HOST_ALLOWLIST_DENIED" }, "allowlists"],
    [400, { error: "Vault address not allowed" }, "allowlists"],
    [403, { code: "OUTBOUND_POLICY_DENIED" }, "allowlists"],
    [403, { code: "VAULT_PERMISSION_DENIED" }, "Vault token"],
    [400, { code: env.VAULT_TOKEN }, "HTTP 400"],
  ]) {
    const { calls, request } = fake([{ error: env.VAULT_TOKEN, ...detail }, status]);
    await assert.rejects(scanAndImport(env, request), (err) =>
      err.message.includes(hint) && !err.message.includes(env.VAULT_TOKEN));
    assert.equal(calls.length, 1);
  }
});

test("Vault example does not expose non-JSON errors, unavailable mounts or provider text", async () => {
  await assert.rejects(scanAndImport(env, async () =>
    new Response("<html>private provider message</html>", { status: 502 })),
  { message: "Vault scan failed (HTTP 502)" });
  for (const [response, reason] of [
    [{ ...scan, summary: [scan.summary[0]] }, "check VAULT_MOUNTS and mount discovery permissions"],
    [{ ...scan, scan_id: undefined }, "missing scan ID"],
  ]) {
    const { calls, request } = fake([response, 200]);
    await assert.rejects(scanAndImport(env, request), {
      message: "Vault scan was incomplete (" + reason + "). Nothing was imported",
    });
    assert.equal(calls.length, 1);
  }
});

test("Vault example diagnoses partial scans without printing mount names or provider errors", async () => {
  for (const [flag, hint] of [
    ["permissionDenied", "Vault list and read permissions"],
    ["truncated", "item limit"],
    ["hasExcludedPaths", "excluded paths"],
    ["hasErrors", "listed items"],
  ]) {
    const item = { ...scan.summary[0], complete: false, [flag]: true, error: env.VAULT_TOKEN };
    const { calls, request } = fake([{ ...scan, summary: [item, scan.summary[1]] }, 200]);
    await assert.rejects(scanAndImport(env, request), (err) =>
      err.message.includes(hint) && !err.message.includes(env.VAULT_TOKEN) && !err.message.includes(item.mount));
    assert.equal(calls.length, 1);
  }
});
